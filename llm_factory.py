import os
from typing import Optional
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langchain_core.callbacks import BaseCallbackHandler

load_dotenv()

class TokenUsageCallback(BaseCallbackHandler):
    """
    Callback handler to track prompt, completion, and total tokens across LLM calls.
    """
    def __init__(self):
        super().__init__()
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.call_count = 0

    def on_llm_end(self, response, **kwargs):
        self.call_count += 1
        llm_output = response.llm_output or {}
        token_usage = llm_output.get("token_usage", {})
        
        # Check standard usage formats
        p_tok = token_usage.get("prompt_tokens", 0) or token_usage.get("input_tokens", 0)
        c_tok = token_usage.get("completion_tokens", 0) or token_usage.get("output_tokens", 0)
        t_tok = token_usage.get("total_tokens", 0)

        # Some providers report usage in generation info
        if not t_tok and response.generations:
            for gen_list in response.generations:
                for gen in gen_list:
                    msg = getattr(gen, "message", None)
                    if msg and hasattr(msg, "response_metadata"):
                        usage = msg.response_metadata.get("token_usage", {})
                        p_tok += usage.get("prompt_tokens", 0)
                        c_tok += usage.get("completion_tokens", 0)
                        t_tok += usage.get("total_tokens", 0)

        self.prompt_tokens += p_tok
        self.completion_tokens += c_tok
        self.total_tokens += (t_tok if t_tok else (p_tok + c_tok))

    def reset(self):
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.call_count = 0

    def get_stats(self):
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "call_count": self.call_count
        }

def get_llm(temperature: float = 0.1, callbacks: Optional[list] = None) -> ChatOpenAI:
    """
    Shared OpenAI-compatible client for Groq or OpenRouter, used by both architectures.
    """
    provider = os.getenv("LLM_PROVIDER", "openrouter").lower()
    if provider not in ("openrouter", "groq"):
        raise ValueError("LLM_PROVIDER must be openrouter or groq")
    key_name = "GROQ_API_KEY" if provider == "groq" else "OPENROUTER_API_KEY"
    api_key = os.getenv(key_name)
    model = (os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile") if provider == "groq"
             else os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct"))

    if not api_key:
        raise ValueError(f"{key_name} environment variable is not set in .env")

    from openai import DefaultHttpxClient
    from tools.audit import http_request_hook, http_response_hook
    from tools.request_policy import routing_preferences
    return ChatOpenAI(
        model=model,
        api_key=api_key,
        base_url="https://api.groq.com/openai/v1" if provider == "groq" else "https://openrouter.ai/api/v1",
        temperature=temperature,
        timeout=60,
        max_retries=2,
        extra_body={"provider": routing_preferences(model)} if provider == "openrouter" else None,
        http_client=DefaultHttpxClient(event_hooks={"request": [http_request_hook], "response": [http_response_hook]}),
        callbacks=callbacks
    )
