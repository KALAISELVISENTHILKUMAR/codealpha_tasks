# Signal / Safe — Phishing Awareness Lab

A self-contained, responsive browser learning module for a cybersecurity awareness internship project (Task 2). Built with semantic HTML, CSS, and vanilla JavaScript. It has no framework, package manager, third-party runtime, external asset, or network dependency.

## Learning objectives

By completing the module, learners should be able to:

1. Identify common phishing cues such as unexpected urgency, vague identities, unusual data requests, and mismatched context.
2. Read a domain carefully and recognize that familiar words in a URL do not establish trust.
3. Recognize social-engineering pressure, including authority, secrecy, and unusual recipient changes.
4. Choose a safer response: pause, verify independently, report, and seek help promptly after a possible interaction.

## Features

- Three short lessons with fictional email, URL, and social-engineering examples.
- Expandable explanations, a five-question interactive quiz, answer-by-answer feedback, score, results, and replay.
- Keyboard-operable controls, semantic landmarks, visible focus indicators, skip link, live feedback/progress, and responsive small-screen layout.
- No data collection, real credential prompts, clickable sample addresses, or outbound links.

## Safety and ethical framing

This is educational content, not an email filter, URL scanner, incident-response service, or claim of real attack detection. All examples and identities are fictional; illustrative domains use the reserved `.example` suffix. Address strings are plain text, not links. The quiz retains its answer selections in page memory only and makes no network requests. Do not adapt the examples to impersonate real organizations or solicit real secrets. In a real incident, use your organization's approved reporting channel and follow its security guidance.

## Run locally

No install or build step is needed. Open `index.html` in a modern browser, or serve the directory with Python:

```sh
cd CodeAlpha_PhishingAwarenessTraining
python3 -m http.server 8000
```

Then visit `http://localhost:8000`. To host as a static site, serve the directory contents from any static file host; there is no backend or build pipeline. Do not add an analytics or tracking script without a clear privacy review and consent.

## Tests

Uses Node's built-in test runner; there are no npm dependencies:

```sh
node --test
```

The tests cover question count and safe fictional content, correct/incorrect scoring, unanswered questions, and result messages. Browser behavior can also be checked by opening `index.html` and completing/replaying the quiz.

## Screenshot

> **Screenshot placeholder:** Add a screenshot of the locally running module here after capturing it in a browser. No screenshot is included in this source package.

## Reflection

A useful lesson from building this module is that phishing awareness is more than spotting typos: context, urgency, recipient changes, and independent verification matter. The training deliberately avoids functioning links and real-world targets so learners can practice safely. A future improvement could be a facilitator-reviewed version tailored to an organization's own reporting process, without collecting learner credentials or personal data.

## Project files

- `index.html` — accessible course content and quiz shell
- `styles.css` — responsive visual design
- `app.js` — quiz behavior and scoring
- `test/app.test.js` — dependency-free unit tests
- `LICENSE` — MIT license
