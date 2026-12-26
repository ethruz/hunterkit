import { ChatCompletionsProvider, ChatCompletionsConfig, ProviderError } from './ChatCompletionsProvider';

export { ProviderError };

/**
 * Any OpenAI-compatible /chat/completions server. Configured by:
 *   HUNTERKIT_BASE_URL  e.g. https://api.openai.com/v1
 *   HUNTERKIT_API_KEY
 *   HUNTERKIT_MODELS    comma-separated; the FIRST is the primary
 * There are no default models: with none configured, generateCompletion throws.
 */
export interface OpenAICompatConfig extends Partial<Omit<ChatCompletionsConfig, 'apiKeyName'>> {}

export class OpenAICompatProvider extends ChatCompletionsProvider {
  constructor(config: OpenAICompatConfig = {}) {
    super({
      ...config,
      baseUrl: config.baseUrl ?? process.env.HUNTERKIT_BASE_URL ?? '',
      apiKey: config.apiKey || process.env.HUNTERKIT_API_KEY || '',
      apiKeyName: 'HUNTERKIT_API_KEY',
      models: config.models?.length ? config.models : parseModels(process.env.HUNTERKIT_MODELS)
    });
  }
}

export interface EndpointInfo {
  /** What to print: host, or "Gemini (…)". */
  label: string;
  /** Printed in yellow; the run continues. */
  warning?: string;
  /** Printed in red; the run must not start. */
  error?: string;
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/**
 * Where requests (and the API key) will go. A plain http:// URL to a non-local host sends the key
 * unencrypted, so it gets a warning; anything that is not http(s) is an error.
 */
export function describeEndpoint(baseUrl: string | undefined): EndpointInfo {
  if (!baseUrl) return { label: 'Gemini (generativelanguage.googleapis.com)' };
  let u: URL;
  try {
    u = new URL(baseUrl);
  } catch {
    return { label: '(invalid)', error: 'HUNTERKIT_BASE_URL is not a valid URL.' };
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    return { label: u.protocol, error: `HUNTERKIT_BASE_URL must be http(s), got ${u.protocol}` };
  }
  if (u.username || u.password) {
    return { label: u.host, error: 'HUNTERKIT_BASE_URL must not contain credentials; put the key in HUNTERKIT_API_KEY.' };
  }
  if (u.protocol === 'http:' && !LOCAL_HOSTS.has(u.hostname)) {
    return { label: u.host, warning: `plain http:// to ${u.host}: your API key would be sent UNENCRYPTED. Use https://.` };
  }
  return { label: u.host };
}

export function parseModels(raw: string | undefined): string[] {
  return (raw ?? '').split(',').map((m) => m.trim()).filter(Boolean);
}
