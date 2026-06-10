/* Phishing Awareness Training - interactive quiz logic */
(function () {
  'use strict';

  // Correct answers
  const ANSWERS = {
    q1: 'c',  // Verify with IT, check the sender domain
    q2: 'b',  // amazon.com.account-update.info is the look-alike
    q3: 'c',  // MFA
    q4: 'b',  // Call the CEO on a known number to verify
    q5: 'c'   // Report to security team
  };

  const EXPLANATIONS = {
    q1: 'Always verify password-expiry claims via a known channel. Domain "helpdesk-corp.co" is suspicious; IT usually uses your company domain.',
    q2: 'The real registered domain is on the right before the TLD. "amazon.com.account-update.info" means the site is "account-update.info", not Amazon.',
    q3: 'Even a stolen password is useless to the attacker if MFA is enabled, because they also need the second factor (phone, token, key).',
    q4: 'This is the classic "CEO gift-card scam" (BEC). Always verify high-value, unusual requests via a second channel — never the channel used in the request.',
    q5: 'Reporting helps the security team block the campaign for everyone. Use the built-in "Report Phish" button when available.'
  };

  const form = document.getElementById('quizForm');
  const resultBox = document.getElementById('quizResult');

  if (!form) return;

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    let score = 0;
    const total = Object.keys(ANSWERS).length;
    const details = [];

    Object.keys(ANSWERS).forEach(function (q) {
      const selected = form.querySelector('input[name="' + q + '"]:checked');
      const chosen = selected ? selected.value : null;
      const correct = chosen === ANSWERS[q];
      if (correct) score += 1;
      details.push({
        q: q,
        chosen: chosen,
        correct: correct,
        explanation: EXPLANATIONS[q]
      });
    });

    let cls = 'fail';
    let title = 'Be careful!';
    if (score === total)        { cls = 'pass'; title = 'Excellent! You are phishing-aware.'; }
    else if (score >= total/2)  { cls = 'warn'; title = 'Not bad, but review the explanations below.'; }

    let html = '<h3>' + title + ' &mdash; ' + score + ' / ' + total + '</h3>';
    html += '<ul style="margin-top:0.8rem; padding-left:1.2rem;">';
    details.forEach(function (d, idx) {
      const mark = d.correct ? '&#10004;' : '&#10008;';
      html += '<li style="margin-bottom:0.6rem;">';
      html += '<strong>Q' + (idx + 1) + ':</strong> ' + mark + ' &mdash; ' + d.explanation;
      html += '</li>';
    });
    html += '</ul>';

    resultBox.className = 'result ' + cls;
    resultBox.innerHTML = html;
    resultBox.classList.remove('hidden');
    resultBox.scrollIntoView({ behavior: 'smooth' });
  });
})();
