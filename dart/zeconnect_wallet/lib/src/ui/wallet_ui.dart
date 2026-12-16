/// What a wallet plugs into the zeconnect screens: the account a pairing
/// pays from, how an amount reads, and its own proposal, send and swap
/// quote. The screens never build, sign or broadcast; they show what these
/// return and answer the app through [ZeconnectSession].
library;

import 'package:flutter/widgets.dart';

import '../connector.dart' show SwapDeposit;
import '../handoff.dart';
import '../session.dart' show SendResult, ZeconnectSession;
import '../state.dart' show IncomingRequest, IncomingSwapRequest;
import 'strings.dart';

/// A wallet's refusal to pay a request, thrown from
/// [ZeconnectWalletUi.preparePayment] or [ZeconnectWalletUi.prepareSwap]
/// before anything is signed. [reason] is shown to the person and sent to
/// the app with notBuilt (§6.3).
class CannotPay implements Exception {
  const CannotPay(this.reason);
  final String reason;

  @override
  String toString() => reason;
}

/// One transaction proposed for a payment request: built, not signed.
final class PreparedPayment {
  const PreparedPayment({
    required this.feeZat,
    required this.totalZat,
    required this.send,
    this.release,
  });

  /// The proposed transaction's network fee, in zatoshi.
  final int feeZat;

  /// What leaves the account in all, every payment and the fee, in
  /// zatoshi.
  final int totalZat;

  /// Signs and broadcasts exactly this proposal. Runs at most once, after
  /// the person approved and the request was recorded as being signed.
  final Future<SendResult> Function() send;

  /// Drops the proposal unsigned: the person declined or left the review,
  /// the request ended, or it could not be recorded.
  final Future<void> Function()? release;
}

/// A swap quote taken for a swap payment request (SWAP §2), with the
/// deposit it pays: built, not signed.
final class PreparedSwap {
  const PreparedSwap({
    required this.deposit,
    required this.quotedReceive,
    required this.feeZat,
    required this.totalZat,
    required this.send,
    this.release,
    this.providerName,
    this.expiresAt,
    this.refundAddress,
  });

  /// Where the deposit goes, as the answer reports it.
  final SwapDeposit deposit;

  /// The provider as the person knows it; [SwapDeposit.provider] when null.
  final String? providerName;

  /// What the provider quotes the recipient receives, in the wallet's
  /// words (SWAP §2 rule 6).
  final String quotedReceive;

  /// The deposit transaction's network fee, in zatoshi.
  final int feeZat;

  /// What leaves the account in all, the deposit and the fee, in zatoshi.
  final int totalZat;

  /// When the provider stops honouring the quote; null when it does not
  /// expire. At or past it nothing is signed and the app hears notBuilt:
  /// the provider would refund the deposit instead of paying.
  final DateTime? expiresAt;

  /// Where the provider refunds a failed swap, when the wallet shows it.
  final String? refundAddress;

  /// Signs and broadcasts the deposit, as [PreparedPayment.send].
  final Future<SendResult> Function() send;

  /// Drops the quote unsigned, as [PreparedPayment.release].
  final Future<void> Function()? release;
}

/// A wake or a return of §2.2 to deliver to the app on this phone.
final class AppReturn {
  const AppReturn({required this.link, required this.text, this.package});

  /// iOS: open only as a Universal Link (`universalLinksOnly`).
  final String link;

  /// Android: the extra `zeconnect.extra.RETURN` of an explicit intent
  /// with action `zeconnect.action.RETURN` to [package].
  final String text;

  /// Android: the package that handed the offer over.
  final String? package;
}

/// An offer another app on this phone handed over (§2.1), or why it was
/// refused before the core read it.
final class HandedOverOffer {
  const HandedOverOffer(String this.text, {this.returnPackage}) : refused = null;
  const HandedOverOffer.refused(String this.refused)
      : text = null,
        returnPackage = null;

  /// Android: the `zeconnect.extra.OFFER` extra of a `zeconnect.action.PAIR`
  /// intent, and the package from `Activity.getLaunchedFromPackage()`,
  /// null when it did not share its identity.
  factory HandedOverOffer.fromIntent(Object? extra, {String? launchedFrom}) {
    try {
      return HandedOverOffer(offerFromIntentExtra(extra), returnPackage: launchedFrom);
    } on HandoffRefused catch (e) {
      return HandedOverOffer.refused(e.reason);
    }
  }

  /// iOS and Android: a link `prefix#offer` to this wallet's link prefix.
  factory HandedOverOffer.fromLink(String link, String prefix) {
    try {
      return HandedOverOffer(offerFromLink(link, prefix));
    } on HandoffRefused catch (e) {
      return HandedOverOffer.refused(e.reason);
    }
  }

  final String? text;
  final String? returnPackage;

  /// Shown only while nothing is paired or pairing.
  final String? refused;
}

/// Opens the wallet's own scanner and returns the text read, or null when
/// the person closed it.
typedef OfferScanner = Future<String?> Function(BuildContext context);

/// The wallet's side of the screens. Extend it; only [accountId] and
/// [preparePayment] are required.
abstract class ZeconnectWalletUi {
  const ZeconnectWalletUi();

  /// The account a new pairing pays from; null while none is open, and
  /// confirming a pairing then says [ZeconnectStrings.noAccount].
  String? get accountId;

  /// Proposes, without signing, one transaction from [account] paying
  /// exactly [request]'s payments: each address its amount, one output per
  /// payment, nothing else but change and the fee (§6.2 rule 9). Read
  /// `request.uri` with the wallet's own ZIP 321 reader and throw
  /// [CannotPay] when [outputsMismatch] finds a difference, or for any
  /// other reason the wallet cannot build exactly that transaction. Any
  /// other exception is shown, and sent to the app, as its text.
  Future<PreparedPayment> preparePayment(IncomingRequest request, String account);

  /// Quotes [request] (SWAP §2 rules 3 and 5: exactly `zat` in, the asked
  /// asset on the asked chain out, any refund to [account]) and estimates
  /// the deposit, without signing; throws as [preparePayment]. A wallet
  /// whose hello does not set `swaps` never receives a swap request.
  Future<PreparedSwap> prepareSwap(IncomingSwapRequest request, String account) async =>
      throw CannotPay(strings.swapsUnsupported);

  /// The screens' text.
  ZeconnectStrings get strings => const ZeconnectStrings();

  /// [zat] for display. Default: exact decimal ZEC, `150000000` reads
  /// `1.5 ZEC`, never rounded.
  String formatZat(int zat) {
    final sign = zat < 0 ? '-' : '';
    final a = zat.abs();
    final frac = (a % 100000000).toString().padLeft(8, '0').replaceFirst(RegExp(r'0+$'), '');
    return '$sign${a ~/ 100000000}${frac.isEmpty ? '' : '.$frac'} ZEC';
  }

  /// The wallet's scanner; null shows only the field to paste a code into.
  OfferScanner? get scanOffer => null;

  /// Delivers a wake or a return of §2.2: iOS opens [AppReturn.link] only
  /// as a Universal Link; Android sends [AppReturn.text] to
  /// [AppReturn.package]. True when an app took it; false drops the
  /// pairing. Needed only when the wallet's hello sets `handoffReturn`.
  Future<bool> returnToApp(AppReturn target) async => false;

  /// Android: the label of [package], shown as the app a pairing of §2.2
  /// came from; null shows the package name.
  Future<String?> appLabel(String package) async => null;
}

/// The wallet name the screens use: the hello's, or [fallback] while the
/// session has none.
String walletNameOf(ZeconnectSession session, String fallback) =>
    session.connector?.wallet.walletName ?? fallback;
