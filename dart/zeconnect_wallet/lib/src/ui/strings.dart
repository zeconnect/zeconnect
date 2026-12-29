/// Every string the zeconnect screens show, and the reasons they send the
/// app, in English. A wallet translates them by subclassing
/// [ZeconnectStrings] and returning its subclass from
/// [ZeconnectWalletUi.strings].
library;

import '../connector.dart' show SigningBar;
import '../ffi/zeconnect_ffi.dart'
    show
        ConnectErrorExceptionExpired,
        ConnectErrorExceptionMalformed,
        ConnectErrorExceptionWrongNetwork;
import '../handoff.dart' show ConcurrentOffers;
import '../handoff_channel.dart' show HandoffRefusal, HandoffUndelivered;
import '../mailbox.dart' show MailboxException;
import '../session.dart' show SessionUnavailable, SessionUnavailableKind;

class ZeconnectStrings {
  const ZeconnectStrings();

  // ------------------------------------------------------------ connect

  String get connectTitle => 'Connect an app';
  String get unavailableNoLibrary => 'Connecting apps is not part of this build.';
  String get unavailableNetwork => 'Connecting apps works on mainnet and testnet only.';
  /// [cause] is [SessionUnavailable.cause]; the default text does not show
  /// it.
  String unavailableSavedConnection(Object? cause) => 'The saved connection could not be read.';

  String unavailable(SessionUnavailable u) => switch (u.kind) {
        SessionUnavailableKind.noLibrary => unavailableNoLibrary,
        SessionUnavailableKind.network => unavailableNetwork,
        SessionUnavailableKind.savedConnectionUnreadable => unavailableSavedConnection(u.cause),
      };

  String get endedByApp => 'The app ended the connection.';
  String get intro => 'An app shows a connect code. Scan it, then check that both screens '
      'show the same six digits. The app never holds your keys: every payment it asks for '
      'is approved here.';
  String get scanCode => 'Scan connect code';
  String get pasteCode => 'Or paste the code';
  String get pasteCodeOnly => 'Paste the connect code';
  String get connect => 'Connect';
  String get theApp => 'the app';
  String get thisWallet => 'This wallet';
  String connectingTo(String app) => 'Connecting to $app…';
  String get cancel => 'Cancel';

  /// §2.2: no code; the person approves the app opened from this phone.
  String approveAppQuestion(String app, String wallet) => 'Connect $app to $wallet?';
  String get anAppOnThisPhone => 'an app on this phone';

  /// Android: the system said that [source] handed the offer over.
  String openedFrom(String source, String wallet) => 'Opened from $source. Approve only if you just '
      'tapped Connect there. It can then ask $wallet for payments; you approve each one.';

  /// iOS: [host] is the app's own claim, empty when it is not known.
  String claimsToBe(String host, String wallet) =>
      '${host.isEmpty ? '$wallet cannot check which app this is.' : 'This app says it is $host. $wallet cannot check that.'} '
      'Approve only if you just tapped Connect in that app. It can then ask $wallet for payments; you approve each one.';

  /// [clock] is the time left to approve, `m:ss`.
  String approveWithin(String clock) => 'Approve · $clock';
  String get reject => 'Reject';

  /// §4.4: the code both screens show.
  String appShowsCode(String app) => '$app shows this code:';
  String get codesMatch => 'The codes match';
  String get codesDiffer => 'They differ';

  String connectedTo(String app) => 'Connected to $app';
  String get anApp => 'an app';
  String get paymentRequests => 'Payment requests';
  String get noPaymentRequests => 'No payment requests.';
  String payees(int n) => n == 1 ? '1 payee' : '$n payees';
  String get swapPayment => 'Swap payment';
  String get disconnect => 'Disconnect';

  String get noAccount => 'Open an account first.';
  String get wakeUndelivered => 'Could not reach the app to connect. Try again from the app.';
  String returnUndelivered(String wallet) => 'Could not return to the app, so $wallet disconnected it.';
  String alreadyConnecting(String wallet) =>
      '$wallet is already connecting to or connected with an app. Disconnect it first.';
  String get codeExpired => 'That code has expired. Ask the app for a new one.';
  String get concurrentOffers =>
      'Two apps tried to connect at once, so neither was connected. Try again from the app.';
  String get notAConnectCode => 'That is not an app connect code.';
  String get otherNetwork => 'That app is on another network.';
  String get relayUnreachable => 'The relay could not be reached; retrying.';

  /// A handed-over offer refused before the core read it, or a wake no
  /// app took (the pairing was dropped).
  String refusal(HandoffRefusal r) => switch (r.cause) {
        HandoffUndelivered() => wakeUndelivered,
        ConcurrentOffers() => concurrentOffers,
        _ => r.reason,
      };

  /// A refusal or failure, for the screen.
  String error(Object e, String wallet) => switch (e) {
        StateError(:final message) when message.contains('already active') => alreadyConnecting(wallet),
        ConnectErrorExceptionExpired() => codeExpired,
        ConcurrentOffers() => concurrentOffers,
        ConnectErrorExceptionMalformed() => notAConnectCode,
        ConnectErrorExceptionWrongNetwork() => otherNetwork,
        MailboxException() => relayUnreachable,
        HandoffUndelivered() => returnUndelivered(wallet),
        _ => somethingFailed,
      };

  /// Any other failure. The exception's text is not shown: it can name
  /// stored data.
  String get somethingFailed => 'That did not work. Try again.';

  // ------------------------------------------------------------- review

  String get reviewPaymentTitle => 'Review payment';
  String asksToPay(String app) => '$app asks you to pay, in one transaction:';
  /// §6.2 rule 13: the name is the app's own claim.
  String appClaim(String app) => '“$app” is the name the app gave itself.';
  String get requestCode => 'Request code';
  String requestCodeHint(String app) => '$app shows the same code beside this request.';
  String get amount => 'Amount';
  String get to => 'To';
  String namedBy(String app) => 'Named by $app';
  /// The whole memo, which the payee receives (§6.2 rule 13).
  String get memo => 'Memo, sent to the payee';

  /// The app's text for the payer, sent to nobody.
  String messageFrom(String app) => 'Message from $app';
  String get showFullAddress => 'Show full address';
  String get showShortAddress => 'Show less';

  /// A payee with a transparent address (§6.2 rule 13).
  String get payeeIsPublic => 'Public: anyone can see this address and the amount on the Zcash chain.';
  String get networkFee => 'Network fee';
  String get total => 'Total';
  String get workingOutFee => 'Working out the fee…';
  String get approveAndSend => 'Approve and send';
  String tellCannotPay(String app) => 'Tell $app it cannot be paid';
  String get decline => 'Decline';
  String cannotPay(String wallet, String reason) => '$wallet cannot pay this request: $reason';
  String get requestGone => 'This request is no longer open. Nothing was sent.';
  String get requestExpired => 'This request expired. Nothing was sent.';
  String requestWithdrawn(String app) => '$app took this request back. Nothing was sent.';

  /// Why an open review closed, or a request was not signed.
  String requestEnded(SigningBar? how, String app) => switch (how) {
        SigningBar.expired => requestExpired,
        SigningBar.withdrawn => requestWithdrawn(app),
        _ => requestGone,
      };

  /// The answer's record could not be written, so it was not sent.
  String get answerNotSaved => 'The answer could not be saved, so it was not sent. Try again.';

  /// The send failed in a way the session did not report.
  String get sendOutcomeUnknown => 'The send stopped before its outcome was known.';

  /// Sent to the app as notBuilt when the pairing names no account.
  String get noAccountForApp => 'No account is set for this app.';

  /// Sent to the app as notBuilt when the wallet gave no reason.
  String walletCannotPay(String wallet) => '$wallet cannot pay this request.';

  // --------------------------------------------------------------- swap

  String get reviewSwapTitle => 'Review swap payment';
  String asksToSwap(String app) => '$app asks you to pay in another asset, through a swap:';
  String get recipient => 'Recipient';
  String get showTokenId => 'Show token id';
  String get hideTokenId => 'Hide token id';
  String get paidIn => 'Paid in';
  String get youSend => 'You send';
  String get provider => 'Provider';
  String get recipientReceives => 'Recipient receives (quoted)';
  /// Beside [recipientReceives], in units of the same asset (SWAP §2 rule 6).
  String owedSays(String app) => 'Owed, according to $app';
  String get depositAddress => 'Deposit address';
  String get refundsGoTo => 'Refunds go to';
  String get swapIsPublic => 'Public: the deposit to the provider is visible on the Zcash chain, '
      'and the payout is visible on its own chain.';
  String get gettingQuote => 'Getting a quote…';
  String cannotSwap(String wallet, String reason) => '$wallet cannot pay this swap: $reason';

  /// Sent to the app as notBuilt.
  String get swapsUnsupported => 'This wallet does not pay swaps.';
  String get quoteExpiredBeforeShown => 'The quote expired before it could be shown.';
  String get quoteExpiredBeforeApproval => 'The quote expired before approval; ask again.';

  // ------------------------------------------------------------- answer

  String get sendingTitle => 'Sending…';
  String get sendingBody => 'Submitting your transaction to the network…';
  String get sentTitle => 'Sent';
  String get builtUnsentTitle => 'Not confirmed sent';
  String get notSentTitle => 'Not sent';
  String get declinedTitle => 'Declined';
  String sentBody(String txid) => 'Sent. Transaction $txid';
  String get declinedBody => 'Declined. Nothing was sent.';
  String notSentBody(String reason) => 'Not sent: $reason';
  String builtUnsentBody(String? txid, String reason) =>
      'Built but not confirmed sent${txid == null ? '' : ' ($txid)'}. $reason '
      "Don't pay this again until the wallet's history shows how it went.";
  String get notAnsweredTitle => 'Not sent';
  String recordsUnreadableBody(String wallet) => '$wallet could not read its records, so nothing was signed '
      'and the app was told nothing. The request stays open; try again later.';
  String get done => 'Done';
}
