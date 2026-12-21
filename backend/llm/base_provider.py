"""Abstract base class for all LLM providers."""
from abc import ABC, abstractmethod
from typing import Literal
from dataclasses import dataclass


@dataclass
class LLMResponse:
    content: str
    provider: str
    model: str
    tokens_used: int
    latency_ms: int
    input_tokens: int = 0
    output_tokens: int = 0


class BaseLLMProvider(ABC):
    """
    All providers implement this single interface.
    The rest of the application never touches provider SDKs directly.
    """

    @abstractmethod
    async def complete(
        self,
        system_prompt: str,
        user_message: str,
        response_format: Literal["text", "json"] = "json",
        max_tokens: int = 1000,
        temperature: float = 0.1,
    ) -> LLMResponse:
        """
        Send a completion request and return a normalized response.
        Always returns LLMResponse — never raises on retryable errors
        (retries handled internally per provider).
        """
        ...

    @abstractmethod
    async def health_check(self) -> bool:
        """Verify the provider is reachable and credentials are valid."""
        ...

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable name e.g. 'azure_openai', 'anthropic'."""
        ...


class NullLLMProvider(BaseLLMProvider):
    """Fallback used when no real LLM provider can be constructed or reached
    (e.g. no API key configured).

    It lets the server boot in *manual-only* mode — manual tools, plugins, the
    web UI and reporting all keep working — while any feature that genuinely
    needs the LLM (autonomous scan, AI planner) fails with a clear, actionable
    message instead of crashing the whole process at startup.
    """

    def __init__(self, attempted: str = "none", reason: str = ""):
        self._attempted = attempted
        self._reason = reason

    @property
    def provider_name(self) -> str:
        return f"null (LLM unavailable; attempted '{self._attempted}')"

    async def health_check(self) -> bool:
        return False

    async def complete(self, system_prompt, user_message,
                       response_format="json", max_tokens=1000, temperature=0.1) -> "LLMResponse":
        raise RuntimeError(
            "No LLM provider is configured or reachable, so AI-driven features "
            "(autonomous scan, AI planner) are unavailable. Set a valid api_key "
            "in .security.yml for your active_provider (or fallback_provider) and "
            f"restart. Attempted provider: '{self._attempted}'."
            + (f" Last error: {self._reason}" if self._reason else "")
        )
