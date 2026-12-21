//! Prints the test-, main- and regtest-network addresses the Dart tests use as fixtures.
//! cargo run --example fixture_addresses
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

fn main() {
    let t = NetworkType::Test;
    let ua = |rs: Vec<Receiver>| {
        unified::Address::try_from_items(Revision::R0, rs.into_iter().map(Uitem::Data).collect()).unwrap().encode(&t)
    };
    println!("orchardUa2 = {}", ua(vec![Receiver::Orchard([2; 43])]));
    println!("orchardUa3 = {}", ua(vec![Receiver::Orchard([3; 43])]));
    println!("sapling4 = {}", ZcashAddress::from_sapling(t, [4; 43]).encode());
    println!("orchardSaplingUa4 = {}", ua(vec![Receiver::Sapling([4; 43]), Receiver::Orchard([4; 43])]));
    println!("transparent7 = {}", ZcashAddress::from_transparent_p2pkh(t, [7; 20]).encode());
    println!("tex9 = {}", ZcashAddress::from_tex(t, [9; 20]).encode());
    println!("mainSapling4 = {}", ZcashAddress::from_sapling(NetworkType::Main, [4; 43]).encode());
    let main_ua = |rs: Vec<Receiver>| {
        unified::Address::try_from_items(Revision::R0, rs.into_iter().map(Uitem::Data).collect())
            .unwrap()
            .encode(&NetworkType::Main)
    };
    println!("mainOrchardUa2 = {}", main_ua(vec![Receiver::Orchard([2; 43])]));
    println!("mainOrchardSaplingUa4 = {}", main_ua(vec![Receiver::Sapling([4; 43]), Receiver::Orchard([4; 43])]));
    let r = NetworkType::Regtest;
    let rua = |rs: Vec<Receiver>| {
        unified::Address::try_from_items(Revision::R0, rs.into_iter().map(Uitem::Data).collect()).unwrap().encode(&r)
    };
    println!("regtestOrchardUa2 = {}", rua(vec![Receiver::Orchard([2; 43])]));
    println!("regtestSapling4 = {}", ZcashAddress::from_sapling(r, [4; 43]).encode());
    println!("regtestOrchardSaplingUa4 = {}", rua(vec![Receiver::Sapling([4; 43]), Receiver::Orchard([4; 43])]));
}
