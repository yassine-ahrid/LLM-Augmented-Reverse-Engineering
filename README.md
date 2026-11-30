# LLM-Augmented-Reverse-Engineering

This tool reads C source code and pulls out indicators of compromise (IoCs), such as IP addresses and domains. You can try it with the synthetic samples in [synthetic_dataset/samples](synthetic_dataset/samples/). Results can be exported as STIX 2.1.

## Run locally

From the project folder, run these commands with Python 3.11.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run ui/app.py
```

Open [localhost:8501](http://localhost:8501) and try one of the samples. Ollama is optional and adds a local explanation of the code.

For the API, run `python -m uvicorn api.main:app` and open [localhost:8000/docs](http://localhost:8000/docs).

## Tests

Run `python -m pytest -q` from the project folder.
