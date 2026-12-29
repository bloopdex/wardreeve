# aegis-client for Python

```python
from aegis_client import Client, Question, Resource

aegis = Client("https://id.example.com/t/acme", client_id=..., client_secret=..., audience="https://docs.example.com")
decision = aegis.check(Question("read", Resource("docs.document", "1"), token=token))
if not decision.allowed:
    ...
```

See [the overview of all libraries](https://github.com/bloopdex/aegis/tree/main/sdk) and `example/app.py`.
