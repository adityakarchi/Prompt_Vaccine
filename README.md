# Prompt Vaccine 🛡️

## Overview
Prompt Vaccine is a safety layer that analyzes user prompts,
detects hallucination risk, and injects guardrail instructions
before passing the prompt to an LLM.

## Architecture
User Prompt
   ↓
Risk Analyzer
   ↓
Prompt Vaccine (Rule Injection)
   ↓
LLM (Groq)

## Risk Categories
- Time-sensitive
- Numeric precision
- Needs sources
- High-stakes (medical/finance/legal)
- Vague scope

## Experiments
| Prompt | Risk Level | Behavior |
|------|-----------|----------|
| GDP 2025 | HIGH | No hallucination |
| Stocks | HIGH | No guarantees |
| Cancer | MEDIUM | Professional advice |
| Transformers | LOW | Normal response |

## Why not RAG?
RAG grounds knowledge. Prompt Vaccine controls behavior.
They are complementary.
