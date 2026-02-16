# 🚀 Deployment Guide: AI Prompt Firewall

Your application is configured to run both the **FastAPI Backend** and **Streamlit UI** together in a single deployment on Streamlit Cloud.

## 📦 Prerequisites

1. **GitHub Repository**: Ensure this codebase is pushed to a GitHub repository.
2. **Groq API Key**: You need your `GROQ_API_KEY` ready.
3. **Streamlit Cloud Account**: Sign up at [share.streamlit.io](https://share.streamlit.io/).

## 🛠️ Deployment Steps

1. **Push to GitHub**
   - Commit and push all your code to GitHub.
   - *Note: `.env` and `.streamlit/secrets.toml` are ignored for security.*

2. **Deploy on Streamlit Cloud**
   - Go to [Streamlit Cloud](https://share.streamlit.io/).
   - Click **"New app"**.
   - Select your repository, branch (e.g., `main`), and main file path (`app.py`).

3. **Configure Secrets (CRITICAL)**
   - Before clicking "Deploy", click on **"Advanced settings"**.
   - Go to the **"Secrets"** section.
   - Paste your configuration in TOML format:

```toml
GROQ_API_KEY = "your_groq_api_key_here"
LLM_ENABLED = "true"
```

4. **Launch**
   - Click **"Deploy"**.
   - Streamlit will install dependencies from `requirements.txt`.
   - The app will start, and the embedded FastAPI backend will launch automatically in the background.

## 🔍 Verification

Once deployed:
1. The sidebar should show **"✅ FastAPI Backend Online"**.
2. Go to **"Live Firewall Simulation"** and test a prompt (e.g., "What is AI?").
3. Go to **"Audit Log Explorer"** to see your request logged.

## ⚠️ Troubleshooting

- **"FastAPI Backend Offline"**: 
  - Check the app logs in the Streamlit dashboard via "Manage app" (bottom right).
  - Look for "Embedded FastAPI" errors.
  - Ensure `GROQ_API_KEY` is set correctly in Secrets.

- **Logs & storage**:
  - The collected audit logs are ephemeral on Streamlit Cloud (they disappear on restart).
  - For production persistence, you would need to connect a database (e.g., Supabase, PostgreSQL).
