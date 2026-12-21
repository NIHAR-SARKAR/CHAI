"""
Reads config, returns the correct provider instance.
To add a new provider: create providers/myprovider.py, add one case here.
Nothing else changes.
"""
import logging
from llm.base_provider import BaseLLMProvider, NullLLMProvider

logger = logging.getLogger(__name__)


def get_provider(config, provider_name: str | None = None) -> BaseLLMProvider:
    """
    Returns an instantiated provider. Uses config.llm.active_provider by default.
    Pass provider_name to override (e.g. for fallback logic).
    """
    name = provider_name or config.llm.active_provider

    match name:
        case "azure_openai":
            from llm.providers.azure_openai import AzureOpenAIProvider
            return AzureOpenAIProvider(config)
        case "openai":
            from llm.providers.openai_direct import OpenAIDirectProvider
            return OpenAIDirectProvider(config)
        case "anthropic":
            from llm.providers.anthropic_claude import AnthropicClaudeProvider
            return AnthropicClaudeProvider(config)
        case "amazon_bedrock":
            from llm.providers.amazon_bedrock import AmazonBedrockProvider
            return AmazonBedrockProvider(config)
        case "openrouter":
            from llm.providers.openrouter import OpenRouterProvider
            return OpenRouterProvider(config)
        case "huggingface":
            from llm.providers.huggingface import HuggingFaceProvider
            return HuggingFaceProvider(config)
        case _:
            raise ValueError(
                f"Unknown LLM provider: '{name}'. "
                f"Valid options: azure_openai, openai, anthropic, amazon_bedrock, openrouter, huggingface. "
                f"To add a new provider, create llm/providers/<name>.py and add a case here."
            )


def _safe_build(config, name: str):
    """Construct a provider, returning (provider, error). Never raises.

    Provider SDKs (e.g. the OpenAI SDK used by several providers) now raise in
    their *constructor* when no api_key is set, so construction itself must be
    guarded — otherwise a keyless fallback provider crashes the whole server.
    """
    try:
        return get_provider(config, name), None
    except Exception as e:
        logger.warning(f"Could not construct LLM provider '{name}': {e}")
        return None, e


async def _is_healthy(provider) -> bool:
    if provider is None:
        return False
    try:
        return await provider.health_check()
    except Exception as e:
        logger.warning(f"Health check raised for provider '{getattr(provider, 'provider_name', '?')}': {e}")
        return False


async def get_provider_with_fallback(config) -> BaseLLMProvider:
    """
    Returns the primary provider if it constructs and is reachable; otherwise the
    configured fallback; otherwise a NullLLMProvider so the server still boots in
    manual-only mode instead of crashing at startup.
    """
    active = config.llm.active_provider
    primary, primary_err = _safe_build(config, active)
    if await _is_healthy(primary):
        return primary

    fallback_name = config.llm.fallback_provider
    last_err = primary_err
    if fallback_name and fallback_name != active:
        logger.warning(f"Primary provider '{active}' unavailable — trying fallback '{fallback_name}'")
        fallback, fb_err = _safe_build(config, fallback_name)
        if await _is_healthy(fallback):
            logger.warning(f"Using fallback LLM provider '{fallback_name}'")
            return fallback
        last_err = fb_err or primary_err

    logger.error(
        f"No usable LLM provider (primary='{active}', fallback='{fallback_name or 'none'}'). "
        f"Starting in MANUAL-ONLY mode: manual tools and the web UI work, but autonomous "
        f"scan and the AI planner are disabled until a valid api_key is configured."
    )
    return NullLLMProvider(attempted=active, reason=str(last_err) if last_err else "")
