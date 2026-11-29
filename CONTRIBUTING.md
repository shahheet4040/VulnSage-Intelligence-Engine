# Contributing to VulnSage

Thank you for your interest in contributing to **VulnSage**!

## Code of Conduct
Please ensure a respectful and inclusive environment.

## Development Setup

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/shahheet4040/VulnSage-Intelligence-Engine.git
   cd VulnSage-Intelligence-Engine
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # Or on Windows: .venv\Scripts\Activate.ps1
   ```

3. Install development dependencies:
   ```bash
   pip install -e ".[dev]"
   ```

4. Run tests:
   ```bash
   pytest
   ```

## Pull Request Guidelines
- Keep pull requests focused on a single change or fix.
- Ensure all tests pass.
- Maintain evidence provenance: never silently drop raw tool output or evidence SHA-256 hashes.
- Follow conservative correlation principles: avoid overly aggressive grouping across different assets or services.
