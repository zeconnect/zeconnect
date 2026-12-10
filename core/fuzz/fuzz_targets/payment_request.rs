//! The PaymentRequest URI check (§6.2 check_request) with fuzzed wallet
//! declarations. Checked: an accepted request rebuilds, through
//! build_request, to a URI with the same payments.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::Network;
use zeconnect::payment::{PaymentSpec, build_request, check_request};
use zeconnect_fuzz::Input;

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let (Some(flags), Some(maxp)) = (inp.u8(), inp.u16()) else { return };
    let Ok(uri) = std::str::from_utf8(inp.0) else { return };
    let network = [Network::Main, Network::Test, Network::Regtest][(flags % 3) as usize];
    let (multi, nu63) = (flags & 4 != 0, flags & 8 != 0);
    let max_zat = if flags & 16 != 0 { 2_100_000_000_000_000 } else { 100_000_000 };
    let maxp = if multi && maxp >= 2 && flags & 32 != 0 { maxp } else { 0 };
    let Ok(payments) = check_request(uri, network, max_zat, multi, nu63, maxp) else { return };
    let specs: Vec<PaymentSpec> = payments
        .iter()
        .map(|p| PaymentSpec { address: p.address.clone(), amount_zat: p.amount_zat, label: p.label.clone() })
        .collect();
    let rebuilt = build_request(&specs, network, max_zat, multi, nu63, maxp).expect("accepted payments rebuild");
    assert_eq!(check_request(&rebuilt, network, max_zat, multi, nu63, maxp).unwrap(), payments);
});
