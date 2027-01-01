# wardreeve-client for Python

Sign people in and ask who may do what, with [Wardreeve](https://github.com/bloopdex/wardreeve). Beta, for evaluation: nobody outside the project has examined it.

```sh
pip install wardreeve-client==1.0.0b5      # with FastAPI: "wardreeve-client[fastapi]==1.0.0b5"
```

```python
from wardreeve_client import Client, Question, Resource

wardreeve = Client("https://id.example.com/t/acme", client_id=..., client_secret=..., audience="https://docs.example.com")
decision = wardreeve.check(Question("read", Resource("docs.document", "1"), token=token))
if not decision.allowed:
    ...
```

See [the overview of all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk) and `example/app.py`.
