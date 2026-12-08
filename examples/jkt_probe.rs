use open_cisco_zta::crypto::dpop::DpopSigner;
fn main() {
    for name in ["zta-forged-enroll-01", "16c9a2962d8528cca8700dfdeb68ed613cfe4874"] {
        match DpopSigner::from_cng(name) {
            Ok(s) => println!("CNG {name} -> jkt={}", s.jkt()),
            Err(e) => println!("CNG {name} -> ERR {e}"),
        }
    }
    for p in ["C:/tmp/zta-inject/cng_enroll_pub.pem"] {
        let pem = std::fs::read_to_string(p).unwrap();
        match DpopSigner::from_pem(&pem) {
            Ok(s) => println!("PEM {p} -> jkt={}", s.jkt()),
            Err(e) => println!("PEM {p} -> ERR {e}"),
        }
    }
    println!("target dha_pub_key_hash = Xy5OBfeBQTo0wv-9GB4_Y4maKBsvlYUVmVOG3PEG42M");
}
