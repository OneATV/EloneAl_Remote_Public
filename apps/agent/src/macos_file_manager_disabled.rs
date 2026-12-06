// Only ordinary, manually accepted file transfers are enabled on macOS.
use std::{io,path::{Path,PathBuf}};
use serde_json::Value;
pub(crate) fn move_no_overwrite(src:&Path,dst:&Path)->io::Result<()>{
    std::fs::hard_link(src,dst)?;
    let _=std::fs::remove_file(src);
    Ok(())
}
pub(crate) fn valid_name(_: &str)->bool{false}
pub(crate) fn directory(_: &str)->Result<PathBuf,String>{Err("File manager not enabled on macOS".into())}
pub(crate) fn source_file(_: &str)->Result<PathBuf,String>{Err("File manager not enabled on macOS".into())}
pub(crate) fn browse_page(_: &str,_:usize)->Result<Value,String>{Err("File manager not enabled on macOS".into())}
pub(crate) fn mutate(_: &str,_:&str,_:Option<&str>)->Result<Value,String>{Err("File manager not enabled on macOS".into())}
