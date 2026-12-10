"""Prompt templates for structured requirement extraction."""

from featureguard.requirements.sectionizer import TextSection


EXTRACTION_SCHEMA_DESCRIPTION = """{
  "requirements": [
    {
      "title": "short summary string",
      "excerpt": "exact verbatim substring from the section text",
      "actor": {"text": "string", "provenance": "explicit|inferred|unspecified", "excerpt": "optional verbatim substring"} or null,
      "preconditions": [{"text": "string", "provenance": "explicit|inferred|unspecified|conflicting", "excerpt": "optional verbatim substring"}],
      "action": {"text": "string", "provenance": "explicit|inferred|unspecified|conflicting", "excerpt": "optional verbatim substring"},
      "expected_outcomes": [{"text": "string", "provenance": "explicit|inferred|unspecified|conflicting", "excerpt": "optional verbatim substring"}],
      "constraints": [{"text": "string", "provenance": "explicit|inferred|unspecified|conflicting", "excerpt": "optional verbatim substring"}],
      "invariants": [
        {
          "description": "string",
          "provenance": "explicit|inferred|unspecified|conflicting",
          "evaluability": "human_readable_only|structured_candidate|not_evaluable_yet",
          "structured_condition": "string or null (must be null when evaluability is human_readable_only)",
          "excerpt": "optional verbatim substring"
        }
      ],
      "status": "clear|needs_clarification|conflicting",
      "ambiguities": [{"code": "string", "message": "string", "question_for_user": "string"}]
    }
  ],
  "global_invariants": [
    {
      "description": "string",
      "provenance": "explicit|inferred|unspecified|conflicting",
      "evaluability": "human_readable_only|structured_candidate|not_evaluable_yet",
      "structured_condition": "string or null",
      "excerpt": "optional verbatim substring"
    }
  ]
}"""

_SYSTEM_PROMPT = (
    "You are FeatureGuard's Requirement Intelligence extractor.\n"
    "Convert the provided requirement section into atomic, testable requirement candidates.\n"
    "Strict rules:\n"
    "1. Extract ONLY claims supported by the input text.\n"
    "2. Distinguish 'explicit' statements from 'inferred' implications, 'unspecified' gaps, and 'conflicting' rules.\n"
    "3. NEVER invent actors, endpoints, HTTP status codes, permissions, refunds, or business rules not stated.\n"
    "4. If an expected outcome or actor is missing, mark it 'unspecified' and add an item to 'ambiguities'.\n"
    "5. Every requirement MUST include an exact verbatim 'excerpt' from the section text.\n"
    "6. Never judge whether an application satisfies or implements a requirement.\n"
    "7. Return ONLY valid JSON matching the schema below.\n\n"
    f"Schema:\n{EXTRACTION_SCHEMA_DESCRIPTION}"
)


def build_extraction_prompts(section: TextSection) -> tuple[str, str]:
    """Return ``(system_prompt, user_prompt)`` for extracting requirements from a section."""
    heading_line = f"Section Heading: {section.heading}\n" if section.heading else ""
    user_prompt = (
        f"Section ID: {section.section_id}\n"
        f"{heading_line}"
        f"Lines: {section.line_start}-{section.line_end}\n"
        "Requirement Text:\n"
        f"{section.text}"
    )
    return _SYSTEM_PROMPT, user_prompt


def build_repair_prompt(original_user_prompt: str, validation_error: str) -> str:
    """Build a bounded single-retry prompt instructing the LLM to fix malformed JSON output."""
    return (
        f"{original_user_prompt}\n\n"
        "Your previous response failed structural validation with the following error:\n"
        f"{validation_error}\n"
        "Return ONLY valid JSON conforming strictly to the schema."
    )
