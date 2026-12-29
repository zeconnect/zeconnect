/// Test support for a wallet that integrates zeconnect_wallet: [TestApp]
/// plays the app over a real mailbox ([startTestMailbox]) and the same
/// core, and the app-side types it uses are exported here, so a wallet's
/// tests never import `src/`. Not for production code.
library;

export 'src/ffi/zeconnect_ffi.dart'
    show
        AppPairing,
        Event,
        EventIgnored,
        EventPaymentRequest,
        EventPaymentResult,
        EventRekeyed,
        EventRequestStatus,
        EventRequestStatusQuery,
        EventRevokeBehind,
        EventRevoked,
        EventSwapPaymentRequest,
        EventSwapPaymentResult,
        EventTxStatus,
        EventTxStatusQuery,
        Fetched,
        MailboxRoute,
        PaymentResult,
        PaymentSpec,
        RequestId,
        RequestStatusAnswer,
        ResultStatus,
        Session,
        SessionBytes,
        SessionInfo,
        SwapDetails,
        SwapPaymentResult,
        SwapPaymentSpec,
        TxIds,
        TxStatus,
        TxStatusAnswer;
export 'src/test_app.dart';
