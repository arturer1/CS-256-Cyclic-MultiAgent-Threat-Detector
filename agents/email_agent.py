import os
from typing import Dict, Any, Optional
from langchain_community.vectorstores import FAISS
from langchain_community.embeddings import HuggingFaceEmbeddings
from state.schema import ThreatState

# Module-level cache: Load model and index once, reuse across all invocations
_CACHED_EMBEDDINGS: Optional[HuggingFaceEmbeddings] = None
_CACHED_VECTOR_STORE: Optional[FAISS] = None

def get_vector_store() -> Optional[FAISS]:
    """
    Singleton loader for the FAISS vector store and HuggingFace embeddings
    to prevent repetitive model deserialization overhead.
    """
    global _CACHED_EMBEDDINGS, _CACHED_VECTOR_STORE
    index_path = os.getenv("EMAIL_INDEX_PATH", "faiss_index/")
    
    if not os.path.exists(index_path):
        return None

    if _CACHED_VECTOR_STORE is None:
        if _CACHED_EMBEDDINGS is None:
            _CACHED_EMBEDDINGS = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")
        _CACHED_VECTOR_STORE = FAISS.load_local(
            index_path, 
            _CACHED_EMBEDDINGS, 
            allow_dangerous_deserialization=True
        )
    return _CACHED_VECTOR_STORE

def retrieve_similar_emails(query: str, k: int = 3):
    """
    Performs a vector similarity search using FAISS against the pre-indexed 
    SpamAssassin and synthetic phishing datasets.
    """
    vector_store = get_vector_store()
    if vector_store is None:
        return "No similar historical emails found in the local database."
        
    docs = vector_store.similarity_search_with_score(query, k=k)
    return [{"text": doc.page_content, "label": doc.metadata.get("label", "unknown"),
             "source": doc.metadata.get("source"), "distance": float(score)} for doc, score in docs]

def email_verification_node(state):
    from tools.analysis_engine import pipeline_node
    return pipeline_node(state, "email")
