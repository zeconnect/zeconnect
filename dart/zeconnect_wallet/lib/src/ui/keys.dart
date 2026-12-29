/// Keys on the widgets of the zeconnect screens, for a wallet's widget and
/// device tests.
library;

import 'package:flutter/widgets.dart';

abstract final class ZeconnectKeys {
  // Connect an app.
  static const unavailable = Key('zeconnect_unavailable');
  static const error = Key('zeconnect_error');
  static const endedByApp = Key('zeconnect_ended_by_app');
  static const scan = Key('zeconnect_scan');
  static const offerField = Key('zeconnect_offer_field');
  static const pasteConnect = Key('zeconnect_paste_connect');
  static const cancel = Key('zeconnect_cancel');
  static const code = Key('zeconnect_code');
  static const confirm = Key('zeconnect_confirm');
  static const reject = Key('zeconnect_reject');
  static const openedFrom = Key('zeconnect_opened_from');
  static const paired = Key('zeconnect_paired');
  static const lastError = Key('zeconnect_last_error');
  static const disconnect = Key('zeconnect_disconnect');
  static Key request(String requestIdHex) => Key('zeconnect_request_$requestIdHex');
  static Key swapRequest(String requestIdHex) => Key('zeconnect_swap_request_$requestIdHex');

  // Review payment. [approve] is also the §2.2 approval on Connect an app.
  static Key review(String requestIdHex) => Key('zeconnect_review_$requestIdHex');
  static const appClaim = Key('zeconnect_app_claim');
  static const requestCode = Key('zeconnect_request_code');
  static Key payee(int i) => Key('zeconnect_payee_$i');
  static Key payeeAmount(int i) => Key('zeconnect_payee_amount_$i');
  static Key payeeLabel(int i) => Key('zeconnect_payee_label_$i');
  static Key payeePublic(int i) => Key('zeconnect_payee_public_$i');
  static Key payeeMemo(int i) => Key('zeconnect_payee_memo_$i');
  static Key payeeMessage(int i) => Key('zeconnect_payee_message_$i');
  static Key payeeAddress(int i) => Key('zeconnect_payee_address_$i');
  static Key fullAddress(int i) => Key('zeconnect_full_address_$i');
  static const fee = Key('zeconnect_fee');
  static const total = Key('zeconnect_total');
  static const cannot = Key('zeconnect_cannot');
  static const approve = Key('zeconnect_approve');
  static const notBuilt = Key('zeconnect_not_built');
  static const decline = Key('zeconnect_decline');
  static const answerFailed = Key('zeconnect_answer_failed');

  // Review swap payment.
  static Key swapReview(String requestIdHex) => Key('zeconnect_swap_review_$requestIdHex');
  static const swapLabel = Key('zeconnect_swap_label');
  static const swapRecipient = Key('zeconnect_swap_recipient');
  static const swapAsset = Key('zeconnect_swap_asset');
  static const swapAssetName = Key('zeconnect_swap_asset_name');
  static const swapTokenId = Key('zeconnect_swap_token_id');
  static const swapZat = Key('zeconnect_swap_zat');
  static const swapProvider = Key('zeconnect_swap_provider');
  static const swapQuoted = Key('zeconnect_swap_quoted');
  static const swapOwed = Key('zeconnect_swap_owed');
  static const swapDeposit = Key('zeconnect_swap_deposit');
  static const swapFee = Key('zeconnect_swap_fee');
  static const swapTotal = Key('zeconnect_swap_total');
  static const swapPublic = Key('zeconnect_swap_public');
  static const swapCannot = Key('zeconnect_swap_cannot');
  static const swapApprove = Key('zeconnect_swap_approve');
  static const swapNotBuilt = Key('zeconnect_swap_not_built');
  static const swapDecline = Key('zeconnect_swap_decline');

  // The answer.
  static const statusTitle = Key('zeconnect_status_title');
  static const answer = Key('zeconnect_answer');
  static const swapAnswer = Key('zeconnect_swap_answer');
  static const requestGone = Key('zeconnect_request_gone');
  static const done = Key('zeconnect_done');
}
