// discord: the Guard-side sink for ONE Discord channel reached through the Broker.: the implementation moved into
// src/delegated-sink.mjs (the only place that can brand a sink as delegated); this file keeps the import path.
export {createDiscordWebhookSink,WEBHOOK_SEND_TIMEOUT_MS} from './delegated-sink.mjs';
