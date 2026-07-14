// Instagram Phishing Detector - Content Script
const BACKEND_URL = 'http://127.0.0.1:5000';

function extractPostData(postElement) {
  const text = postElement.querySelector('span')?.innerText || '';
  const username = postElement.querySelector('a')?.innerText || '';
  const links = [...postElement.querySelectorAll('a')]
    .map(a => a.href)
    .filter(href => !href.includes('instagram.com'));
  
  return { text, username, links };
}

async function analysePost(postElement) {
  const { text, username, links } = extractPostData(postElement);
  
  if (!text && !username) return;

  // Add pending badge
  addBadge(postElement, 'pending', '🔍 Analysing...');

  try {
    // Layer 1: Content analysis
    const contentResult = await fetch(`${BACKEND_URL}/analyse/content`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ post_text: text })
    }).then(r => r.json());

    // Layer 3: Profile validation
    const profileResult = await fetch(`${BACKEND_URL}/analyse/profile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username })
    }).then(r => r.json());

    // Layer 2: URL scanning (if links present)
    let urlResult = { verdict: 'safe', confidence: 1.0 };
    if (links.length > 0) {
      urlResult = await fetch(`${BACKEND_URL}/analyse/url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: links[0] })
      }).then(r => r.json());
    }

    // Combine verdicts
    const verdicts = [contentResult.verdict, profileResult.verdict, urlResult.verdict];
    
    let finalVerdict = 'safe';
    if (verdicts.includes('phishing')) finalVerdict = 'phishing';
    else if (verdicts.includes('suspicious')) finalVerdict = 'suspicious';

    // Show badge
    if (finalVerdict === 'phishing') {
      addBadge(postElement, 'phishing', '🔴 Phishing Detected');
    } else if (finalVerdict === 'suspicious') {
      addBadge(postElement, 'suspicious', '🟡 Suspicious');
    } else {
      addBadge(postElement, 'safe', '🟢 Safe');
    }

  } catch (err) {
    console.error('Phishing detector error:', err);
    addBadge(postElement, 'error', '⚠️ Check failed');
  }
}

function addBadge(postElement, status, text) {
  // Remove existing badge
  const existing = postElement.querySelector('.phishing-badge');
  if (existing) existing.remove();

  const badge = document.createElement('div');
  badge.className = `phishing-badge phishing-badge-${status}`;
  badge.innerText = text;
  postElement.style.position = 'relative';
  postElement.appendChild(badge);
}

function scanPosts() {
  const posts = document.querySelectorAll('article');
  posts.forEach(post => {
    if (!post.dataset.scanned) {
      post.dataset.scanned = 'true';
      analysePost(post);
    }
  });
}

// Initial scan
scanPosts();

// Watch for new posts loading
const observer = new MutationObserver(() => scanPosts());
observer.observe(document.body, { childList: true, subtree: true });