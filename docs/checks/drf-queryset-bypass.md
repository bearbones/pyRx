# `drf-queryset-bypass`

- **Category**: `security` (Category F — Trust Boundaries)
- **Default**: Disabled (`off`); enable with `--checks drf-queryset-bypass` or `all`
- **Default Severity**: `error`

## What It Detects

Reports a Django REST framework view that restricts its queryset by the request, and a handler of the same view that fetches the same model by an identifier alone. `get_object()` looks the object up in the restricted queryset and runs the object permissions. A direct lookup does neither, so a client that sends the identifier of another user's object gets it.

The view must inherit from a class of `rest_framework.generics` or from a generic viewset, also through classes of the project. The objects that its `get_queryset` returns must depend on `self.kwargs` or `self.request`, other than on query parameters. Handlers are the HTTP methods, `retrieve`, `update`, `partial_update`, `destroy`, methods decorated with `action`, and an overridden `get_object`.

Reported lookups:

- `Model.objects.get(pk=...)` and `Model.objects.filter(pk=...)`
- `get_object_or_404(Model, pk=...)`
- `self.queryset.get(pk=...)`

The identifier must come from the URL, `request.data` or the query parameters.

## Example

```python
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from models import Invoice

class InvoiceViewSet(viewsets.ModelViewSet):
    def get_queryset(self):
        return Invoice.objects.filter(owner=self.request.user)

    @action(detail=True, methods=["post"])
    def pay(self, request, pk=None):
        invoice = Invoice.objects.get(pk=pk)   # reported: any invoice
        return Response(invoice.pay())
```

### Fixed

```python
        invoice = self.get_object()
```

## What It Leaves Out

- Handlers that call `get_object`, `get_queryset` or `filter_queryset` anywhere.
- Handlers with a permission test of their own: a condition on the user, a call or decorator whose name mentions permissions or access, or `permission_classes` on the action.
- Lookups with a second condition, such as `get(pk=pk, owner=request.user)`.
- Lookups of another model than the one in the queryset, and lookups made in a helper function.
- Querysets that contain all objects for some values of `self.request.method` or `self.action`.
- Querysets whose only restriction is an empty result, such as `none()` for anonymous users.
- Restrictions that come from a mixin or a filter backend outside the project.

A project that checks the object in a middleware or signal is still reported.

The check reads the sources again and verifies them against the index, as
[`stalled-read-loop`](stalled-read-loop.md) does: files that changed are reported as
failed, and the sources must be present under the project root of the index.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.drf-queryset-bypass]
enabled = true
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[drf-queryset-bypass]`
