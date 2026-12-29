/// Wallet side of zeconnect (docs/CONNECT.md) over the shared Rust core.
library;

export 'src/connector.dart';
export 'src/ffi/zeconnect_ffi.dart'
    show
        AppHello,
        BuildInfo,
        CheckedPayment,
        ConnectErrorException,
        ConnectErrorExceptionAccess,
        ConnectErrorExceptionAccessUnsupported,
        ConnectErrorExceptionAmount,
        ConnectErrorExceptionBadKey,
        ConnectErrorExceptionCommitMismatch,
        ConnectErrorExceptionCrypto,
        ConnectErrorExceptionExpired,
        ConnectErrorExceptionLabel,
        ConnectErrorExceptionLifecycleUnsupported,
        ConnectErrorExceptionMalformed,
        ConnectErrorExceptionMemo,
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
        HistoryEntry,
        HistoryState,
        Network,
        RequestState,
        SignInRequest,
        SwapPaymentSpec,
        TxState,
        buildInfo,
        WalletHello;
export 'src/handoff.dart';
export 'src/handoff_channel.dart' hide handoffChannelName, heldHandoff;
export 'src/mailbox.dart' show MailboxException;
export 'src/native.dart' hide bundledLibraryPath;
export 'src/records.dart';
export 'src/session.dart';
export 'src/state.dart'
    show
        IncomingAccessRequest,
        IncomingRequest,
        IncomingSignIn,
        IncomingSwapRequest,
        MemoryWalletStore,
        PendingRequest,
        WalletStore,
        hexOf;
export 'src/ui/connect_screen.dart';
export 'src/ui/keys.dart';
export 'src/ui/review.dart';
export 'src/ui/strings.dart';
export 'src/ui/surfacer.dart';
export 'src/ui/wallet_ui.dart' hide walletNameOf;
