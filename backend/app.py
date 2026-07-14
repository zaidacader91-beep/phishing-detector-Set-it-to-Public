from flask import Flask, request, jsonify
import requests
from groq import Groq
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

RAPIDAPI_KEY = "1f4b64dad3msh011fe9e9f5457b6p16829fjsn67ef1db9b926"
RAPIDAPI_HOST = "instagram-scraper-20251.p.rapidapi.com"
GROQ_API_KEY = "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"
groq_client = Groq(api_key=GROQ_API_KEY)

# ── Layer 1: Post content analysis (RAG + LLM) ──────────────────────────────
@app.route('/analyse/content', methods=['POST'])
def analyse_content():
    data = request.get_json()
    post_text = data.get('post_text', '')

    print(f"[DEBUG] Analysing content: {post_text[:100]}")

    try:
        prompt = f"""You are a phishing detection expert. Analyse this Instagram post and determine if it is phishing, suspicious, or safe.

Post text: "{post_text}"

Respond in this exact JSON format only, no other text:
{{"verdict": "safe" or "suspicious" or "phishing", "confidence": 0.0 to 1.0, "reason": "brief explanation"}}"""

        response = groq_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1
        )

        reply = response.choices[0].message.content
        print(f"[DEBUG] Groq response: {reply}")

        import json
        clean = reply.strip().replace('```json', '').replace('```', '').strip()
        result = json.loads(clean)

        return jsonify({
            'layer': 'content',
            'input': post_text,
            'verdict': result.get('verdict', 'unknown'),
            'confidence': result.get('confidence', 0.0),
            'reason': result.get('reason', '')
        })

    except Exception as e:
        print(f"[DEBUG] Error: {str(e)}")
        return jsonify({'error': str(e), 'layer': 'content'}), 500

# ── Layer 2: Link sandboxing ─────────────────────────────────────────────────
@app.route('/analyse/url', methods=['POST'])
def analyse_url():
    data = request.get_json()
    url = data.get('url', '')

    print(f"[DEBUG] Scanning URL: {url}")

    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

        headers = {
            "x-apikey": "12d3eb99e0da55588e6b2beda2aa4c61dc8efeebd9c1efa4df513c2a229f10d7"
        }

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=15
        )

        print(f"[DEBUG] VirusTotal status: {response.status_code}")

        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)

            if malicious > 0:
                verdict = 'phishing'
                confidence = 0.95
            elif suspicious > 0:
                verdict = 'suspicious'
                confidence = 0.75
            else:
                verdict = 'safe'
                confidence = 0.85

            return jsonify({
                'layer': 'url',
                'input': url,
                'verdict': verdict,
                'confidence': confidence,
                'scan_stats': stats
            })
        else:
            return jsonify({
                'layer': 'url',
                'input': url,
                'verdict': 'unknown',
                'confidence': 0.0,
                'note': 'URL not yet scanned by VirusTotal'
            })

    except Exception as e:
        print(f"[DEBUG] Error: {str(e)}")
        return jsonify({'error': str(e), 'layer': 'url'}), 500

# ── Layer 3: Profile validation ──────────────────────────────────────────────
@app.route('/analyse/profile', methods=['POST'])
def analyse_profile():
    data = request.get_json()
    username = data.get('username', '')

    print(f"[DEBUG] Fetching profile for: {username}")

    headers = {
        "x-rapidapi-key": RAPIDAPI_KEY,
        "x-rapidapi-host": RAPIDAPI_HOST,
        "Content-Type": "application/json"
    }

    try:
        response = requests.get(
            "https://instagram-scraper-20251.p.rapidapi.com/userinfo/",
            headers=headers,
            params={"username_or_id": username},
            timeout=15
        )
        print(f"[DEBUG] Status code: {response.status_code}")
        print(f"[DEBUG] Response: {response.text[:500]}")

        profile = response.json().get('data', {})

        follower_count = profile.get('follower_count', 0)
        following_count = profile.get('following_count', 1)
        is_verified = profile.get('is_verified', False)
        media_count = profile.get('media_count', 0)
        ratio = follower_count / max(following_count, 1)

        if is_verified and follower_count > 10000:
            verdict = 'safe'
            confidence = 0.95
        elif follower_count < 100 and following_count > 1000:
            verdict = 'phishing'
            confidence = 0.85
        elif ratio < 0.1 and not is_verified:
            verdict = 'suspicious'
            confidence = 0.70
        else:
            verdict = 'safe'
            confidence = 0.60

        return jsonify({
            'layer': 'profile',
            'input': username,
            'verdict': verdict,
            'confidence': confidence,
            'profile_data': {
                'follower_count': follower_count,
                'following_count': following_count,
                'is_verified': is_verified,
                'media_count': media_count
            }
        })

    except requests.exceptions.Timeout:
        print("[DEBUG] Request timed out!")
        return jsonify({'error': 'RapidAPI request timed out', 'layer': 'profile'}), 504

    except Exception as e:
        print(f"[DEBUG] Error: {str(e)}")
        return jsonify({'error': str(e), 'layer': 'profile'}), 500

# ── Health check ─────────────────────────────────────────────────────────────
@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok'})

if __name__ == '__main__':
    app.run(debug=False, host='127.0.0.1', port=5000, use_reloader=False)