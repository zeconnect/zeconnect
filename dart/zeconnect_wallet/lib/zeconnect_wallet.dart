/// Wallet side of zeconnect (docs/CONNECT.md) over the shared Rust core.
library;

export 'src/connector.dart';
export 'src/ffi/zeconnect_ffi.dart'
    show
        AppHello,
        BuildInfo,
        CheckedPayment,
        ConnectErrorException,
        ConnectErrorExceptionAmount,
        ConnectErrorExceptionBadKey,
        ConnectErrorExceptionCommitMismatch,
        ConnectErrorExceptionCrypto,
        ConnectErrorExceptionExpired,
        ConnectErrorExceptionLabel,
        ConnectErrorExceptionMalformed,
        ConnectErrorExceptionMultiRecipientUnsupported,
        ConnectErrorExceptionNotShielded,
        ConnectErrorExceptionOrchardNeedsNu63,
        ConnectErrorExceptionQueriesUnsupported,
        ConnectErrorExceptionRevoked,
        ConnectErrorExceptionState,
        ConnectErrorExceptionSwap,
        ConnectErrorExceptionSwapsUnsupported,
        ConnectErrorExceptionTooLarge,
        ConnectErrorExceptionTooManyPayments,
        ConnectErrorExceptionUnknownQuery,
        ConnectErrorExceptionUnknownRequest,
        ConnectErrorExceptionWrongDirection,
        ConnectErrorExceptionWrongNetwork,
        HandoffReturn,
        Network,
        RequestState,
        SwapPaymentSpec,
        TxState,
        buildInfo,
        WalletHello;
export 'src/handoff.dart';
export 'src/handoff_channel.dart' hide handoffChannelName, heldHandoff;
export 'src/mailbox.dart' show MailboxException;
export 'src/native.dart';
export 'src/records.dart';
export 'src/session.dart';
export 'src/state.dart' show IncomingRequest, IncomingSwapRequest, MemoryWalletStore, WalletStore, hexOf;
export 'src/ui/connect_screen.dart';
export 'src/ui/keys.dart';
export 'src/ui/review.dart';
export 'src/ui/strings.dart';
export 'src/ui/surfacer.dart';
export 'src/ui/wallet_ui.dart' hide walletNameOf;
