"""Hand work to local models running on the NVIDIA GPU via Ollama.
Data sent here never leaves the laptop - use it for private/sensitive text."""
import httpx

from jari_mcp.config import OLLAMA_URL, DEFAULT_MODEL


def register(mcp):
    @mcp.tool()
    async def list_local_models() -> str:
        """List models installed in the local Ollama instance."""
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(f"{OLLAMA_URL}/api/tags")
            r.raise_for_status()
        return "\n".join(f"{m['name']}  ({m['size'] / 1e9:.1f} GB)" for m in r.json().get("models", [])) or "No models installed."

    @mcp.tool()
    async def ask_local_model(prompt: str, model: str = DEFAULT_MODEL, system: str = "") -> str:
        """Run a prompt on a local GPU model (private: nothing leaves this machine).
        Good for summarising confidential documents, drafting, classification."""
        async with httpx.AsyncClient(timeout=300) as c:
            r = await c.post(f"{OLLAMA_URL}/api/generate",
                             json={"model": model, "prompt": prompt, "system": system, "stream": False})
            r.raise_for_status()
        return r.json()["response"]

    @mcp.tool()
    async def embed_text(text: str, model: str = "nomic-embed-text") -> str:
        """Create an embedding vector locally (first step toward local RAG / semantic search)."""
        async with httpx.AsyncClient(timeout=60) as c:
            r = await c.post(f"{OLLAMA_URL}/api/embed", json={"model": model, "input": text})
            r.raise_for_status()
        vec = r.json()["embeddings"][0]
        return f"dim={len(vec)} first8={[round(x, 4) for x in vec[:8]]}"
