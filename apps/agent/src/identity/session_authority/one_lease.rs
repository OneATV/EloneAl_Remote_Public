//! Stage 7 one-lease consumer, isolated behind the native candidate.
//! Reuses actual SessionAuthority mTLS exchange and strict reply parser.
//! No network caller or runtime admission. No authority derives from
//! Relay ACKs or diagnostic paired_remaining_ms.
use super::*;
use crate::{consent_control::Stage7Consent, stage7_native_owner::{Cell,Stage7Time,Clock}};

const MAX_SKEW: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
struct Stamp {
    instant: Instant,
    biased: u64, // QueryInterruptTimePrecise, 100ns
}

impl Stamp {
    fn from_clock(clock:Clock)->Self {
        Self{instant:clock.instant,biased:clock.biased}
    }

    fn elapsed(self, earlier: Self) -> Result<Duration> {
        let a = self.instant.checked_duration_since(earlier.instant).ok_or("authority clock regression")?;
        let b = self.biased.checked_sub(earlier.biased)
            .and_then(|v| v.checked_mul(100)).map(Duration::from_nanos)
            .ok_or("authority biased clock regression")?;
        if self.biased == 0 || earlier.biased == 0 || a.abs_diff(b) > MAX_SKEW {
            return Err("authority clock disagreement".into());
        }
        Ok(a.max(b))
    }

    fn bound(self, until: Instant) -> Result<Bound> {
        let duration = until.checked_duration_since(self.instant).ok_or("authority expiry before send")?;
        let ticks = u64::try_from(duration.as_nanos()/100)?;
        if ticks == 0 || duration > AUTHORITY_FRESHNESS { return Err("authority bound invalid".into()); }
        Ok(Bound { instant: until, biased: self.biased.checked_add(ticks).ok_or("authority clock overflow")? })
    }
}

#[derive(Clone, Copy)]
struct Bound {
    instant: Instant,
    biased: u64,
}
impl Bound {
    fn live(self, now: Stamp) -> bool { now.instant < self.instant && now.biased < self.biased }
}

// Not Clone. Fields private to the actual Authority exchange module.
// Consumption conveys the exact checked context, common attempt and
// original absolute deadlines, not a renewed duration or a remote grant.
pub(crate) struct Stage7Lease {
    context: [u8;147],
    viewer_role: bool,
    attempt: Token,
    sent: Stamp,
    until: Bound,
    cell: Arc<Cell>,
}

impl Stage7Lease {
    pub(crate) fn consume(self) -> ([u8;147], bool, [u8;32], Instant, u64, Instant, u64, Arc<Cell>) {
        (self.context, self.viewer_role, self.attempt, self.sent.instant, self.sent.biased,
            self.until.instant, self.until.biased, self.cell)
    }
}

// An exclusive mode, consumes the unstarted legacy client. The wrapped
// client is private and can never be returned to a renewable mode.
pub(crate) struct Stage7Authority<'a> {
    inner: SessionAuthority,
    consent: Stage7Consent<'a>,
    time: Arc<Stage7Time>,
    previous: Option<(Observation, Stamp, Bound)>,
    started: bool,
    terminal: bool,
    cell: Arc<Cell>,
}

impl SessionAuthority {
    pub(crate) fn into_stage7<'a>(self, consent: Stage7Consent<'a>, time:Arc<Stage7Time>) -> Result<Stage7Authority<'a>> {
        if self.retired || self.observation.is_some() || self.stop_attempt.is_some() ||
            !self.timed.as_ref().is_some_and(|v|v.matches_time(&time)) ||
            !consent.matches_context(&self.context, self.viewer_role) ||
            !consent.live(Instant::now()) {
            return Err("authority attempt or local consent invalid".into());
        }
        let cell = consent.cancellation();
        Ok(Stage7Authority { inner:self, consent, time, previous:None, started:false, terminal:false, cell })
    }
}

impl Stage7Authority<'_> {
    // Advance initial Join or an UNPAIRED pre-probe Renew. The future
    // control owner supplies actual eligibility; this owner observes
    // independent UTC at both boundaries outside the withdrawal lock.
    // Existing blocking HTTP has the original 3s request timeout;
    // local Stop must cancel independently and discard late results.
    pub(crate) fn advance(&mut self, mut eligible: impl FnMut()->bool) -> Result<Option<Stage7Lease>> {
        let result = self.advance_inner(&mut eligible);
        if result.is_err() {
            self.cell.cancel();
            self.terminal=true;
            self.previous=None;
            self.inner.retired=true;
        }
        result
    }

    fn advance_inner(&mut self, eligible:&mut impl FnMut()->bool) -> Result<Option<Stage7Lease>> {
        if self.terminal || !self.consent.live(Instant::now()) || !eligible() { return Err("authority candidate retired or withdrawn".into()); }
        let prior = self.previous.take();
        let request = match (&prior,self.started) {
            (None,false)=>frame(&self.inner.context,1,None)?,
            (Some((p,_,_)),true) if p.deadline.is_none()=>frame(&self.inner.context,2,Some(p))?,
            _=>return Err("authority candidate cannot renew paired observation".into()),
        };
        self.started=true;
        self.inner.retired=true;
        if !self.consent.live(Instant::now()) || !eligible() {
            return Err("authority cancelled before exchange".into());
        }
        let time=&self.time;
        let verifier=self.inner.timed.as_ref().ok_or("missing timed Authority TLS")?;
        verifier.begin_exchange().map_err(|_|"authority TLS preflight denied")?;
        let start=time.observe().map_err(|_|"authority UTC preflight denied")?;
        for cert in &self.inner.utc_certificates {
            start.certificate(cert).map_err(|_|"authority local certificate interval denied")?;
        }
        let sent=Stamp::from_clock(start.clock());
        if let Some((_,anchor,bound))=&prior {
            sent.elapsed(*anchor)?;
            if !bound.live(sent) { return Err("authority previous challenge expired".into()); }
        }
        if !self.consent.live(sent.instant) {
            return Err("authority cancelled before exchange".into());
        }
        // Order this one bounded blocking exchange against delivered Stop.
        // A previously admitted HTTP call may finish; cancellation cannot
        // be recalled and a late observation cannot create a lease.
        self.cell.begin().map_err(|_| "authority exchange cancelled")?;
        let response=self.inner.client.post(self.inner.url.clone())
            .header("content-type","application/octet-stream")
            .header("cache-control","no-store")
            .body(request.to_vec()).send()?;
        let receipt=time.observe().map_err(|_|"authority UTC receipt denied")?;
        verifier.check(true).map_err(|_|"authority actual peer interval denied")?;
        if response.status()!=StatusCode::OK ||
            response.headers().get("content-type").and_then(|v|v.to_str().ok())!=Some("application/octet-stream"){
            return Err("session authorization denied".into());
        }
        let date=single_date(response.headers());
        let mut bytes=Vec::new();
        response.take((RESPONSE+1) as u64).read_to_end(&mut bytes)?;
        let observation=parse(&bytes,&request,sent.instant,Instant::now())?;
        if self.inner.stop_attempt.is_none(){self.inner.stop_attempt=Some(observation.attempt);}
        let verified=time.accept_date(&start,&receipt,&date?).map_err(|_|"authority Date denied")?;
        for cert in &self.inner.utc_certificates{
            verified.certificate(cert).map_err(|_|"authority certificate interval denied")?;
        }
        let now=Stamp::from_clock(verifier.check(true).map_err(|_|"authority actual peer interval denied")?);
        now.elapsed(Stamp::from_clock(verified.clock()))?;
        now.elapsed(sent)?;
        if let Some((_,anchor,bound))=&prior {
            now.elapsed(*anchor)?;
            if !bound.live(now) { return Err("late authority renewal".into()); }
        }
        let until=sent.bound(observation.deadline.unwrap_or(observation.challenge_deadline).min(self.consent.deadline()))?;
        if !until.live(now) || !self.consent.live(now.instant) || !eligible() { return Err("authority observation expired or withdrawn".into()); }
        verifier.check(true).map_err(|_|"authority actual peer interval denied")?;
        let final_time=time.observe().map_err(|_|"authority UTC completion denied")?;
        for cert in &self.inner.utc_certificates {
            final_time.certificate(cert).map_err(|_|"authority certificate interval denied")?;
        }
        let completed=Stamp::from_clock(verifier.check(true).map_err(|_|"authority final peer interval denied")?);
        completed.elapsed(Stamp::from_clock(final_time.clock()))?;
        completed.elapsed(sent)?;
        if !self.consent.live(completed.instant) || !until.live(completed) || prior.as_ref().is_some_and(|(_,_,b)| !b.live(completed)) {
            return Err("authority observation expired at completion".into());
        }
        self.cell.finish().map_err(|_| "authority exchange withdrawn")?;
        if observation.deadline.is_some() {
            // First paired observation irreversibly closes Join/Renew.
            self.terminal=true;
            Ok(Some(Stage7Lease {
                context:self.inner.context,viewer_role:self.inner.viewer_role,
                attempt:observation.attempt,sent,until,cell:Arc::clone(&self.cell),
            }))
        } else {
            self.previous=Some((observation,sent,until));
            Ok(None)
        }
    }

    // Caller cancels local transport first; this may block on the
    // existing bounded HTTP Stop. Never returns a lease or reopens.
    // Independent Stop/withdrawal ingress retains this exact cell
    // before blocking HTTP begins. It cannot reopen the cell.
    pub(crate) fn cancellation(&self) -> Arc<Cell> { Arc::clone(&self.cell) }

    // Still required at each native driver boundary after consuming the
    // lease. This does not reopen Join/Renew or authorize any effect.
    pub(crate) fn local_live(&self, now: Instant) -> bool { self.consent.live(now) }

    pub(crate) fn stop(&mut self) -> Result<()> {
        self.cell.cancel();
        self.terminal=true;
        self.previous=None;
        // Join might have reached Authority even when no complete reply
        // reached this owner. Never report confirmed remote retirement
        // when the exact attempt token is unknown. Do not guess/retry Join.
        let known = stop_context_known(self.started, self.inner.stop_attempt.is_some());
        let result = self.inner.stop();
        if !known { return Err("authority attempt unknown; remote retirement unconfirmed".into()); }
        result
    }
}

fn stop_context_known(started:bool, has_attempt:bool)->bool {
    !started || has_attempt
}

impl Drop for Stage7Authority<'_> {
    fn drop(&mut self) { self.cell.cancel(); }
}

pub(super) fn single_date(headers:&reqwest::header::HeaderMap)->Result<String>{
    let all=headers.get_all("date");
    let mut values=all.iter();
    let date=values.next().ok_or("missing authority Date")?.to_str()?;
    let cache=headers.get_all("cache-control");
    let mut controls=cache.iter();
    if date.len()!=29 || values.next().is_some() ||
        controls.next().and_then(|v|v.to_str().ok())!=Some("no-store") ||
        controls.next().is_some() || headers.contains_key("age") || headers.contains_key("via"){
        return Err("ambiguous or cached authority Date".into());
    }
    Ok(date.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stamp(at:Instant,ms:u64)->Stamp {
        Stamp {instant:at+Duration::from_millis(ms),biased:1_000_000+ms*10_000}
    }

    #[test]
    fn lost_join_reply_is_not_confirmed_retirement(){
        assert!(stop_context_known(false,false));
        assert!(stop_context_known(true,true));
        assert!(!stop_context_known(true,false));
    }

    #[test]
    fn only_single_direct_no_store_date(){
        use reqwest::header::{HeaderMap,HeaderValue};
        let mut h=HeaderMap::new();
        h.insert("cache-control",HeaderValue::from_static("no-store"));
        assert!(single_date(&h).is_err());
        h.insert("date",HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(single_date(&h).is_ok());
        h.append("date",HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(single_date(&h).is_err());
        h.remove("date");
        h.insert("date",HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
        h.insert("age",HeaderValue::from_static("0"));
        assert!(single_date(&h).is_err());
        h.remove("age");h.remove("cache-control");
        assert!(single_date(&h).is_err());
    }

    #[test]
    fn original_dual_anchor_and_equality() {
        let at=Instant::now();
        let start=stamp(at,0);
        let b=start.bound(at+Duration::from_secs(10)).unwrap();
        assert!(b.live(stamp(at,9999)));
        assert!(!b.live(stamp(at,10000)));
        assert!(!b.live(Stamp{instant:at+Duration::from_secs(9),biased:b.biased}));
        assert!(start.bound(at+Duration::from_millis(10001)).is_err());
    }

    #[test]
    fn delayed_receipt_does_not_reanchor() {
        let at=Instant::now();
        let sent=stamp(at,0);
        let receipt=stamp(at,9000);
        assert_eq!(receipt.elapsed(sent).unwrap(),Duration::from_secs(9));
        let bound=sent.bound(at+Duration::from_secs(10)).unwrap();
        assert!(bound.live(receipt));
        assert!(!bound.live(stamp(at,10000)));
    }

    #[test]
    fn regressions_and_disagreement_are_terminal_inputs() {
        let at=Instant::now();
        let old=stamp(at,0);
        assert!(Stamp{instant:at,biased:old.biased-1}.elapsed(old).is_err());
        assert!(Stamp{instant:at,biased:old.biased+2_000_000}.elapsed(old).is_err());
    }
}
