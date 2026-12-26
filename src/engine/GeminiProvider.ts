import { ChatCompletionsProvider, ChatCompletionsConfig, ProviderError } from './ChatCompletionsProvider';

export { ProviderError };

/**
 * Gemini via Google's OpenAI-compatible endpoint. models[0] is the PRIMARY; see
 * ChatCompletionsProvider for the guarantees (tagging, throw on total failure, retries, cooldowns).
 */
export const DEFAULT_MODELS = ['gemini-3.8-flash', 'gemini-2.5-pro', 'gemini-3.5-flash-lite'];

export interface GeminiConfig extends Partial<Omit<ChatCompletionsConfig, 'baseUrl' | 'apiKeyName'>> {}

export class GeminiProvider extends ChatCompletionsProvider {
  constructor(config: GeminiConfig = {}) {
    super({
      ...config,
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
      apiKeyName: 'GEMINI_API_KEY',
      apiKey: config.apiKey || process.env.GEMINI_API_KEY || '',
      models: config.models?.length ? config.models : DEFAULT_MODELS
    });
  }
}
