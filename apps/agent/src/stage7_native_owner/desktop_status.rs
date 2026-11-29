//! First-run native registration and certificate preparation, without a
//! remote session or exposure of private key material to the desktop UI.
use super::{trust_profile::VerifiedProfile,windows_state::prepare_device};
use serde_json::{json,Value};

pub(crate) fn inspect()->Value{
    let profile=match VerifiedProfile::inspect_embedded(){
        Ok(p)=>p,
        Err(_)=>return json!({"mode":"stage7_candidate","state":"profile_unavailable"}),
    };
    match prepare_device(){
        Ok(id)=>json!({"mode":"stage7_candidate","state":"identity_matched",
            "server":profile.relay_origin(),"device_id":id}),
        Err(error)=>json!({"mode":"stage7_candidate","state":"identity_unavailable",
            "server":profile.relay_origin(),"registration_error":error}),
    }
}
