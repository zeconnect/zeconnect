//! The PaymentRequest URI check (§6.2 check_request) with fuzzed wallet
//! declarations. Checked: an accepted request rebuilds, through
//! build_request, to a URI with the same payments but for the memo and the
//! message, which build_request does not write; and those hold no character
//! a wallet cannot show, and something to show.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::Network;
use zeconnect::payment::{PaymentSpec, build_request, check_request, check_shown_name};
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
        .map(|p| PaymentSpec { address: p.address.clone(), amount_zat: p.amount_zat, label: p.label.clone(), transparent: p.transparent })
        .collect();
    let rebuilt = build_request(&specs, network, max_zat, multi, nu63, maxp).expect("accepted payments rebuild");
    let mut payments = payments;
    for p in &mut payments {
        let (memo, message) = (p.memo.take(), p.message.take());
        assert!(memo.is_none_or(|m| !m.is_empty() && m.len() <= 512 && check_shown_name(&m.replace('\n', " ")).is_ok()));
        assert!(message.is_none_or(|m| !m.is_empty() && check_shown_name(&m).is_ok()));
    }
    assert_eq!(check_request(&rebuilt, network, max_zat, multi, nu63, maxp).unwrap(), payments);
});
