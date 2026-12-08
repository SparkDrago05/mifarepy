# 🤝 Contributing to `mifarepy`

Thank you for considering a contribution to **mifarepy**! We value all forms of contributions—bug reports, feature requests, documentation improvements, and code enhancements. To make collaboration smooth and efficient, please follow the guidelines below.

---

## 📋 Code of Conduct

Our community is governed by a [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold its principles and treat everyone with respect and courtesy.

---

## 🛠 Get Started

### 1. Report Issues

- Use **GitHub Issues** to report bugs or request features.
- When filing an issue:
  - Provide a clear title and description.
  - Include steps to reproduce, expected vs. actual behavior, and environment details.
  - Attach logs, screenshots, or minimal code snippets if helpful.

### 2. Fork & Clone

```bash
git clone https://github.com/SparkDrago05/mifarepy.git
cd mifarepy
git checkout -b feature/your-topic
```

- Use a descriptive branch name prefixed with `feature/`, `fix/`, or `docs/`.

### 3. Set Up Development Environment

```bash
python3 -m venv venv
source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

- This installs **mifarepy** in editable mode with the test dependencies.

---

## 🔌 Test on your hardware

You can help without writing code: run the self-test on your reader and card
and [file a hardware report](https://github.com/SparkDrago05/mifarepy/issues/new?template=hardware-report.yml).
Reports for MIFARE Classic **4K** cards and for readers other than the PCR310U
are especially welcome.

```bash
pip install --upgrade mifarepy
mifarepy selftest            # reads only
mifarepy selftest --write    # also writes one sector and puts it back (use a spare card)
```

## 🚧 Writing Code

- Set up with `pip install -e ".[dev,docs]"`.
- Write clear code with meaningful names and Google-style docstrings.
- Add or update **pytest** tests under `tests/`. The built-in simulator lets
  you test almost everything without a reader.
- Before opening a pull request, run all four checks:

  ```bash
  pytest
  ruff check .
  mypy
  mkdocs build --strict
  ```

- Keep the README, the docs, both `llms.txt` files and the CHANGELOG in step
  with the change.
- Maintain or improve code coverage, especially for critical paths.

---

## 💬 Commits & Pull Requests

### Commit Messages

- Follow **Conventional Commits**:
  - `feat: add new reader method`
  - `fix: correct CRC calculation`
  - `docs: update usage guide`
  - `chore: bump version to 1.2.0`

### Pull Request

- Push your branch and open a PR against the `main` branch.
- In the PR description:
  - Summarize the change, motivation, and any linking issue.
  - List manual testing steps, if applicable.
- Respond to review feedback and update your PR until approved.

---

## 🤖 AI-assisted contributions

AI tools (assistants, code completion, chat models) are welcome. What matters
is the quality of what you submit, and that you stand behind it.

- **You are responsible for your contribution.** Understand every line you
  submit, run the checks above, and be ready to explain and change it in
  review. "The AI wrote it" is not an answer to a review question.
- **Mentioning AI help is welcome but not required.** A pull request is judged
  on its quality, its tests and its results.
- **Hardware results must be real.** `mifarepy selftest` output, NAK codes,
  firmware versions and reader behaviour in issues, reports and pull requests
  must come from your own run on a real reader, pasted unedited. Never
  generate, guess or "tidy up" them: the docs and the simulator are built from
  these reports, and an invented one misleads everyone who relies on them.
- **No unattended automation.** Don't open pull requests, issues or comments
  with an automated agent unless a person has read and checked them first.
- **Keep it focused.** Small pull requests that solve one issue are easier to
  review than large generated rewrites.

Maintainers may close contributions that don't follow these points without a
detailed review.

---

## ✅ After Merge

- Celebrate! 🎉 Your contributions help improve **mifarepy** for everyone.
- Keep your fork and branches tidy by deleting merged branches.

---

## 📜 License

By contributing, you agree that your changes will be licensed under the project's [LGPL v3.0 or later](LICENSE).
