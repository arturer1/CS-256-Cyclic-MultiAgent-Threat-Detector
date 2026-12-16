"""Independent judge settings; loading them never changes detector environment."""
from dataclasses import dataclass, field
import os


@dataclass(frozen=True)
class JudgeConfig:
    model: str
    provider: str = "openrouter"
    api_key: str = field(default="", repr=False)
    providers: tuple[str, ...] = ()
    context_tokens: int = 24000
    prompt_tokens: int = 16000
    output_tokens: int = 4096
    margin_tokens: int = 1024

    @classmethod
    def from_env(cls, require_key=True):
        provider = os.getenv("JUDGE_PROVIDER", "openrouter").lower()
        key = os.getenv("JUDGE_API_KEY") or os.getenv("GROQ_API_KEY" if provider == "groq" else "OPENROUTER_API_KEY", "")
        config = cls(model=os.getenv("JUDGE_MODEL", "").strip(), provider=provider, api_key=key,
                     providers=tuple(p.strip() for p in os.getenv("JUDGE_PROVIDERS", "").split(",") if p.strip()),
                     **{k: int(os.getenv("JUDGE_" + k.upper(), str(v))) for k, v in
                        (("context_tokens",24000),("prompt_tokens",16000),("output_tokens",4096),("margin_tokens",1024))})
        config.validate(require_key)
        return config

    def validate(self, require_key=True):
        if self.provider not in ("openrouter", "groq"):
            raise ValueError("JUDGE_PROVIDER must be openrouter or groq")
        if not self.model:
            raise ValueError("Set JUDGE_MODEL explicitly before enabling a judge; no default judge is selected")
        if require_key and not self.api_key:
            raise ValueError("Set JUDGE_API_KEY or the configured provider's API key")
        self.budget()

    def budget(self):
        result = {k: getattr(self,k) for k in ("context_tokens","prompt_tokens","output_tokens","margin_tokens")}
        if min(result.values()) <= 0:
            raise ValueError("Judge token limits must be positive")
        result["input_ceiling"] = min(self.prompt_tokens, self.context_tokens-self.output_tokens-self.margin_tokens)
        if result["input_ceiling"] <= 0:
            raise ValueError("Judge context must reserve space for input, output and safety margin")
        return result

    def public(self):
        return {"model":self.model, "provider":self.provider, "providers":list(self.providers), "temperature":0,
                "token_limits":self.budget()}


def get_judge_llm(config):
    from langchain_openai import ChatOpenAI
    from openai import DefaultHttpxClient
    from tools.audit import http_request_hook, http_response_hook
    routing = {"allow_fallbacks":True, "require_parameters":True}
    if config.providers:
        routing.update(only=list(config.providers), order=list(config.providers))
    elif config.model == "meta-llama/llama-3.3-70b-instruct":
        from tools.request_policy import DEFAULT_ENDPOINTS
        routing.update(only=list(DEFAULT_ENDPOINTS), order=list(DEFAULT_ENDPOINTS))
    return ChatOpenAI(model=config.model, api_key=config.api_key, temperature=0,
                      base_url="https://api.groq.com/openai/v1" if config.provider == "groq" else "https://openrouter.ai/api/v1",
                      timeout=60, max_retries=2,
                      extra_body={"provider":routing} if config.provider == "openrouter" else None,
                      http_client=DefaultHttpxClient(event_hooks={"request":[http_request_hook],"response":[http_response_hook]}))
