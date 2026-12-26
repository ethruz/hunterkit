export interface TokenUsage {
  promptTokens: number;
  completionTokens: number;
  /** Prompt tokens served from the provider's prompt cache, when the API reports it. */
  cachedTokens?: number;
  model: string;
}

export class TokenTracker {
  private totalPromptTokens = 0;
  private totalCompletionTokens = 0;
  private totalCachedTokens = 0;
  private requestCount = 0;

  public record(usage: TokenUsage) {
    this.totalPromptTokens += usage.promptTokens;
    this.totalCompletionTokens += usage.completionTokens;
    this.totalCachedTokens += usage.cachedTokens ?? 0;
    this.requestCount += 1;
  }

  public getSummary() {
    const totalTokens = this.totalPromptTokens + this.totalCompletionTokens;
    // Estimated blended cost calculation (approx. $0.15 / M input, $0.60 / M output for flash tiers)
    const estimatedCostUSD = (this.totalPromptTokens * 0.00000015) + (this.totalCompletionTokens * 0.0000006);

    return {
      totalRequests: this.requestCount,
      promptTokens: this.totalPromptTokens,
      cachedPromptTokens: this.totalCachedTokens,
      completionTokens: this.totalCompletionTokens,
      totalTokens: totalTokens,
      estimatedCostUSD: `$${estimatedCostUSD.toFixed(5)}`
    };
  }
}
