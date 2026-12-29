# wardreeve-client for Python

```sh
pip install https://github.com/bloopdex/wardreeve/releases/download/v1.0.0-beta.2/wardreeve_client-1.0.0b2-py3-none-any.whl
```

```python
from wardreeve_client import Client, Question, Resource

wardreeve = Client("https://id.example.com/t/acme", client_id=..., client_secret=..., audience="https://docs.example.com")
decision = wardreeve.check(Question("read", Resource("docs.document", "1"), token=token))
if not decision.allowed:
    ...
```

See [the overview of all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk) and `example/app.py`.
