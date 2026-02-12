# src/llm_client.py

import os
from src.logger import get_logger

logger = get_logger("llm_client")


class LLMClient:
    """
    LLM Client with lazy loading for production-grade dependency isolation.
    
    Key Features:
    - Lazy imports Groq SDK only when needed
    - Graceful degradation when LLM is unavailable
    - Test-safe mode for governance testing
    - No eager imports at module level
    """
    
    def __init__(self):
        self.client = None
        self._initialized = False
        self.llm_enabled = os.getenv("LLM_ENABLED", "true").lower() == "true"
    
    def _initialize_client(self):
        """Lazy initialization of Groq client"""
        if self._initialized:
            return
        
        if not self.llm_enabled:
            logger.info("LLM disabled via LLM_ENABLED=false")
            self._initialized = True
            return
        
        try:
            # Lazy import - only load Groq when actually needed
            from groq import Groq
            
            api_key = os.getenv("GROQ_API_KEY")
            if not api_key:
                logger.warning("GROQ_API_KEY not set, LLM will be unavailable")
                self.client = None
            else:
                self.client = Groq(api_key=api_key)
                logger.info("Groq LLM client initialized successfully")
            
        except ImportError:
            logger.warning("Groq SDK not available, LLM will be unavailable")
            self.client = None
        except Exception as e:
            logger.error(f"Failed to initialize Groq client: {e}")
            self.client = None
        
        self._initialized = True
    
    def generate(self, prompt: str) -> str:
        """
        Generate response using LLM with graceful degradation.
        
        Args:
            prompt: Input prompt for LLM
            
        Returns:
            Generated response or fallback message
        """
        # Lazy initialization
        self._initialize_client()
        
        # Check if LLM is available
        if not self.llm_enabled:
            return "LLM is disabled. Please enable LLM_ENABLED=true to use this feature."
        
        if self.client is None:
            return "LLM is currently unavailable. Please check your configuration and try again."
        
        try:
            logger.info("Calling Groq LLM")
            
            completion = self.client.chat.completions.create(
                model="llama-3.1-8b-instant",
                messages=[
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2,
                max_tokens=500,
            )
            
            response = completion.choices[0].message.content
            logger.info("LLM response generated successfully")
            return response
            
        except Exception as e:
            logger.error(f"LLM generation failed: {e}")
            return f"I apologize, but I'm unable to process your request due to a technical error: {str(e)}"
    
    def is_available(self) -> bool:
        """Check if LLM is available for use"""
        self._initialize_client()
        return self.llm_enabled and self.client is not None
