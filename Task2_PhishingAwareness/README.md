# Task 2 - Phishing Awareness Training

A self-contained, **single-page** online training module that educates users
about phishing attacks, social engineering, and how to stay safe online.
Includes an interactive 5-question quiz with automatic scoring.

## Files

| File | Purpose |
|------|---------|
| `index.html` | The training module (all 7 sections). |
| `style.css`  | Modern, responsive styling. |
| `script.js`  | Quiz logic and score calculation. |
| `slides_outline.md` | Outline that doubles as a slide-deck plan. |

## How to use

Just open `index.html` in any modern browser — no build step, no server.

```bash
# Optional: serve locally
python -m http.server 8000
# then visit http://localhost:8000
```

## Topics covered

1. What is phishing (with statistics)
2. Recognising phishing emails (anatomy + red flags)
3. Spotting fake websites
4. Social-engineering tactics (urgency, authority, fear, etc.)
5. Best practices &amp; tips
6. Real-world case studies (2016-2023)
7. Interactive 5-question quiz

## Quiz

The quiz has 5 multiple-choice questions covering email verification,
URL inspection, MFA, BEC scams and incident reporting. The result screen
shows the score (X/5) plus an explanation for every answer.
