//! `drf-queryset-bypass`: REST framework handlers that ignore their own `get_queryset`.
use pyrx::{
    bake_program_index,
    check::{Finding, ResolvedCheckConfig, compute_finding_fingerprint, run_checks},
    workspace::SourceSelectionOptions,
};
use std::fs;

fn findings(files: &[(&str, &str)]) -> Vec<Finding> {
    let root = tempfile::tempdir().unwrap();
    for (file, contents) in files {
        fs::write(root.path().join(file), contents).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(root.path().into()),
        no_cache: true,
        ..Default::default()
    };
    let index = bake_program_index(&options, vec![], 1).unwrap();
    let mut config = ResolvedCheckConfig::default();
    config.apply_spec_tokens(["drf-queryset-bypass"]).unwrap();
    let report = run_checks(&index, &config, None, None);
    assert_eq!(report.summary.failed, 0, "{files:?}");
    report.findings
}

const MODELS: &str = "
from django.db import models

class Invoice(models.Model):
    owner = models.ForeignKey('User')

class Country(models.Model):
    code = models.TextField()
";

const VIEW: &str = "
from django.shortcuts import get_object_or_404
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from models import Country, Invoice

class InvoiceViewSet(viewsets.ModelViewSet):
    queryset = Invoice.objects.all()

    def get_queryset(self):
        return Invoice.objects.filter(owner=self.request.user)

    @action(detail=True, methods=['post'])
    def pay(self, request, pk=None):
        invoice = Invoice.objects.get(pk=pk)
        return Response(invoice.pay())
";

const LOOKUP: &str = "Invoice.objects.get(pk=pk)";

fn count(view: &str) -> usize {
    findings(&[("models.py", MODELS), ("views.py", view)]).len()
}

fn with_lookup(lookup: &str) -> usize {
    count(&VIEW.replace(LOOKUP, lookup))
}

#[test]
fn a_lookup_around_the_restricted_queryset_is_reported() {
    let found = findings(&[("models.py", MODELS), ("views.py", VIEW)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].file.as_str(), found[0].line), ("views.py", 16));
    assert!(found[0].message.starts_with("pay() looks up Invoice"));
    assert_eq!(found[0].evidence[0].line, 11);
}

#[test]
fn every_form_of_the_lookup_is_recognized() {
    for lookup in [
        "get_object_or_404(Invoice, pk=pk)",
        "get_object_or_404(Invoice.objects.all(), id=self.kwargs['pk'])",
        "self.queryset.get(pk=pk)",
        "get_object_or_404(self.queryset, pk=pk)",
        "Invoice.objects.get(pk=pk).metadata.get('name')",
        "Invoice.objects.get(pk=pk or request.data['pk'])",
        "None\n        data = request.data\n        invoice = Invoice.objects.get(pk=data['id'])",
        // The first use of the queryset has no other condition.
        "Invoice.objects.filter(pk=pk)\n        first = invoice.first()\n        invoice.filter(owner=request.user).exists()",
        "Invoice.objects.get(pk=pk).lines.filter(paid=False)",
        "Invoice.objects.filter(pk=pk).first()",
        "Invoice.objects.get(id=request.data['invoice'])",
        "Invoice.objects.get(id=request.GET.get('invoice'))",
        "Invoice.objects.get(pk=self.kwargs[self.lookup_field])",
    ] {
        assert_eq!(with_lookup(lookup), 1, "{lookup}");
    }
}

#[test]
fn lookups_that_stay_restricted_are_not_reported() {
    for lookup in [
        "self.get_object()",
        "self.get_queryset().get(pk=pk)",
        "get_object_or_404(self.get_queryset(), pk=pk)",
        // The lookup itself names the owner.
        "Invoice.objects.get(pk=pk, owner=request.user)",
        "Invoice.objects.filter(pk=pk).get(owner=request.user)",
        "get_object_or_404(Invoice.objects.filter(owner=request.user), pk=pk)",
        "get_object_or_404(Invoice.objects.filter(pk=pk), owner=request.user)",
        "Invoice.objects.filter(pk=pk)\n        invoice = invoice.get(owner=request.user)",
        // Another model, which the queryset says nothing about.
        "Country.objects.get(pk=pk)",
        // Not chosen by the client.
        "Invoice.objects.get(pk=DEFAULT)",
        "Invoice.objects.get(pk=request.user.invoice_id)",
        "Invoice.objects.get(pk=pk) if request.user.is_staff else None",
        // Every use of the queryset has another condition.
        "None\n        found = Invoice.objects.filter(pk=pk)\n        invoice = found.get(owner=request.user)\n        found.filter(owner=request.user).exists()",
        "None\n        kwargs = {'pk': request.user.invoice_id}\n        invoice = Invoice.objects.get(pk=kwargs['pk'])",
        "None\n        pk = request.user.invoice_id\n        invoice = Invoice.objects.get(pk=pk)",
        "None\n        i = request.data['i']\n        i = request.user.invoice_id\n        invoice = Invoice.objects.get(pk=i)",
    ] {
        assert_eq!(with_lookup(lookup), 0, "{lookup}");
    }
}

#[test]
fn a_permission_test_in_the_handler_counts() {
    let lookup = "        invoice = Invoice.objects.get(pk=pk)\n";
    for test in [
        "        self.check_object_permissions(request, invoice)\n",
        "        if invoice.owner != request.user:\n            raise PermissionDenied()\n",
        "        principal = request.user\n        if invoice.owner != principal:\n            return Response(status=403)\n",
        "        user = request.user\n        if invoice.owner != user:\n            return Response(status=403)\n",
        "        if invoice.archived:\n            return None\n        elif invoice.owner != request.user:\n            raise PermissionDenied()\n",
    ] {
        let view = VIEW.replace(lookup, &format!("{lookup}{test}"));
        assert_eq!(count(&view), 0, "{test}");
    }
    let own = VIEW.replace(
        "detail=True",
        "detail=True, permission_classes=[IsAdminUser]",
    );
    assert_eq!(count(&own), 0);
}

#[test]
fn a_queryset_that_does_not_depend_on_the_request_restricts_nobody() {
    for queryset in [
        "select_related('owner')",
        "filter(year=self.request.query_params['year'])",
    ] {
        let view = VIEW.replace("filter(owner=self.request.user)", queryset);
        assert_eq!(count(&view), 0, "{queryset}");
    }
    let start = "    def get_queryset(self):\n";
    for only_some in ["self.request.method != 'GET'", "self.action == 'pay'"] {
        let all = format!("        if {only_some}:\n            return Invoice.objects.all()\n");
        let view = VIEW.replace(start, &format!("{start}{all}"));
        assert_eq!(count(&view), 0, "{only_some}");
        let fewer = all.replace("all()", "none()");
        let view = VIEW.replace(start, &format!("{start}{fewer}"));
        assert_eq!(count(&view), 1, "{only_some}");
    }
}

#[test]
fn a_queryset_that_is_open_to_the_handler_is_followed_to_its_source() {
    let start = "    def get_queryset(self):\n";
    for all in [
        "        qs = Invoice.objects.all()\n        if self.action == 'pay':\n            return qs\n",
        "        qs = super().get_queryset()\n        if self.action == 'pay':\n            return qs\n",
    ] {
        let view = VIEW.replace(start, &format!("{start}{all}"));
        assert_eq!(count(&view), 0, "{all}");
        let own = all.replace(
            "()\n        if",
            "().filter(owner=self.request.user)\n        if",
        );
        let view = VIEW.replace(start, &format!("{start}{own}"));
        assert_eq!(count(&view), 1, "{own}");
    }
}

#[test]
fn a_lookup_that_repeats_the_condition_of_the_queryset_is_not_reported() {
    let restricted = "filter(owner=self.request.user)";
    let lookup = "Invoice.objects.filter(account_id=self.kwargs['account_id'])";
    let view = VIEW
        .replace(restricted, "filter(account_id=self.kwargs['account_id'])")
        .replace(LOOKUP, lookup);
    assert_eq!(count(&view), 0);
    let mapping = |view: &str| view.replace("['account_id']", ".get('account_id')");
    assert_eq!(count(&mapping(&view)), 0);
    // Only in the handler.
    let look_up = |by: &str| {
        let (before, after) = view.rsplit_once(lookup).unwrap();
        format!("{before}Invoice.objects.filter(account_id={by}){after}")
    };
    let param = look_up("account_id").replace("pk=None", "account_id");
    assert_eq!(count(&param), 0);
    // Another value from the request, or the opposite condition.
    assert_eq!(count(&look_up("request.data['account']")), 1);
    let excluded = view.replace(
        "return Invoice.objects.filter",
        "return Invoice.objects.exclude",
    );
    assert_eq!(count(&excluded), 1);
    let two = "filter(account_id=self.kwargs['account_id'], owner=self.request.user)";
    let view = VIEW.replace(restricted, two).replace(LOOKUP, lookup);
    assert_eq!(count(&view), 1);
}

#[test]
fn the_model_is_the_one_that_the_queryset_returns() {
    let returned = "return Invoice.objects.filter(owner=self.request.user)";
    let own = "Invoice.objects.filter(owner=self.request.user)";
    let replaced = format!("qs = Country.objects.all()\n        qs = {own}\n        return qs");
    let view = VIEW.replace(returned, &replaced);
    assert_eq!(count(&view), 1);
    assert_eq!(
        count(&view.replace(LOOKUP, "Country.objects.get(pk=pk)")),
        0
    );

    let either = format!("return {own} if self.request.user.id else Invoice.objects.none()");
    assert_eq!(count(&VIEW.replace(returned, &either)), 1);
    let open = format!("return self.queryset if self.action == 'pay' else {own}");
    assert_eq!(count(&VIEW.replace(returned, &open)), 0);

    // A project base without the attribute `queryset`.
    let view = VIEW
        .replace("    queryset = Invoice.objects.all()\n", "")
        .replace(
            own,
            "super().get_queryset().filter(owner=self.request.user)",
        )
        .replace("(viewsets.ModelViewSet)", "(Base)")
        .replace(
            "class InvoiceViewSet",
            "class Base(viewsets.ModelViewSet):
    def get_queryset(self):
        return Invoice.objects.all()

class InvoiceViewSet",
        );
    assert_eq!(count(&view), 1);
}

#[test]
fn a_restriction_from_a_base_of_the_project_is_kept() {
    let base = "class InvoiceViewSet(viewsets.ModelViewSet):";
    let own = "class Own(viewsets.ModelViewSet):
    queryset = Invoice.objects.all()

    def get_queryset(self):
        return Invoice.objects.filter(owner=self.request.user)

class InvoiceViewSet(Own):";
    let returned = "return Invoice.objects.filter(owner=self.request.user)";
    let view = |last: &str| VIEW.replace(returned, last).replace(base, own);
    assert_eq!(
        count(&view("return super().get_queryset().order_by('pk')")),
        1
    );
    // The condition of the subclass is not the only one.
    let account = "return super().get_queryset().filter(account_id=self.kwargs['account_id'])";
    let view = view(account).replace(
        LOOKUP,
        "Invoice.objects.get(account_id=self.kwargs['account_id'])",
    );
    assert_eq!(count(&view), 1);
}

#[test]
fn methods_reached_through_super_are_part_of_the_finding() {
    let view = VIEW
        .replace(
            "class InvoiceViewSet(viewsets.ModelViewSet):",
            "class Tenant(viewsets.ModelViewSet):
    def get_queryset(self):
        return Invoice.objects.filter(owner=self.request.user)

class InvoiceViewSet(Tenant):",
        )
        .replace(
            "        return Invoice.objects.filter(owner=self.request.user)

    @action",
            "        return super().get_queryset()

    @action",
        );
    let found = findings(&[("models.py", MODELS), ("views.py", &view)]);
    assert_eq!(found.len(), 1);
    let tenant = "views.Tenant.get_queryset".to_string();
    assert!(
        found[0].entities.contains(&tenant),
        "{:?}",
        found[0].entities
    );
    let callees = Vec::from_iter(found[0].evidence.iter().map(|step| step.callee.as_str()));
    assert_eq!(callees, ["views.InvoiceViewSet.get_queryset", &tenant]);

    // Two views that reach different methods through one `super()`.
    let two = VIEW
        .replace(
            "class InvoiceViewSet(viewsets.ModelViewSet):",
            "class Shared:",
        )
        .replace(
            "return Invoice.objects.filter(owner=self.request.user)",
            "return super().get_queryset()",
        );
    let mixin = |name: &str, field: &str| {
        format!(
            "
class {name}:
    def get_queryset(self):
        return Invoice.objects.filter({field}=self.request.user)

class {name}View(Shared, {name}, viewsets.ModelViewSet):
    pass
"
        )
    };
    let two = two + &mixin("Own", "owner") + &mixin("Team", "team");
    assert_eq!(count(&two), 2);
}

#[test]
fn an_empty_queryset_for_the_schema_tells_the_model() {
    let returned = "        return Invoice.objects.filter(owner=self.request.user)";
    let view = VIEW.replace(
        returned,
        "        if getattr(self, 'swagger_fake_view', False):
            return Invoice.objects.none()
        return self.request.user.invoices.all()",
    );
    assert_eq!(count(&view), 1);
    let open = view.replace("self.request.user.invoices", "Invoice.objects");
    assert_eq!(count(&open), 0);
}

#[test]
fn a_condition_of_the_class_queryset_is_not_repeated() {
    let own = "return super().get_queryset().filter(pk=self.kwargs['pk'])";
    let view = VIEW.replace(
        "return Invoice.objects.filter(owner=self.request.user)",
        own,
    );
    assert_eq!(count(&view), 0);
    let deleted = view.replace(
        "queryset = Invoice.objects.all()",
        "queryset = Invoice.objects.filter(deleted=False)",
    );
    assert_eq!(count(&deleted), 1);
    let same = deleted.replace(LOOKUP, "self.queryset.get(pk=pk)");
    assert_eq!(count(&same), 0);
    let named = view.replace(
        own,
        "key = self.kwargs['pk']\n        return super().get_queryset().filter(pk=key)",
    );
    assert_eq!(count(&named), 0);
    let alias = view.replace(
        LOOKUP,
        "None\n        key = self.kwargs['pk']\n        invoice = Invoice.objects.get(pk=key)",
    );
    assert_eq!(count(&alias), 0);
}

#[test]
fn an_empty_class_queryset_gives_no_object() {
    let view = VIEW
        .replace(
            "queryset = Invoice.objects.all()",
            "queryset = Invoice.objects.none()",
        )
        .replace(LOOKUP, "self.queryset.get(pk=pk)");
    assert_eq!(count(&view), 0);
}

#[test]
fn methods_of_the_framework_hide_those_of_later_bases() {
    let view = VIEW.replace(LOOKUP, "self.get_object()");
    let code = format!(
        "{view}
class Retrieve:
    def retrieve(self, request, pk=None):
        return Invoice.objects.get(pk=pk)

class Combined(InvoiceViewSet, Retrieve):
    pass
"
    );
    assert_eq!(count(&code), 0);
    let first = code.replace("(InvoiceViewSet, Retrieve)", "(Retrieve, InvoiceViewSet)");
    assert_eq!(count(&first), 1);
    for (base, expected) in [
        ("generics.RetrieveAPIView", 0),
        ("mixins.RetrieveModelMixin, viewsets.GenericViewSet", 0),
        ("generics.DestroyAPIView", 1),
    ] {
        let code = code
            .replace("import viewsets", "import generics, mixins, viewsets")
            .replace("viewsets.ModelViewSet", base);
        assert_eq!(count(&code), expected, "{base}");
    }
}

#[test]
fn names_that_refer_to_each_other_do_not_hang_the_check() {
    let view = format!(
        "{VIEW}
def make(qs):
    previous = qs
    qs = previous

    class Inner(viewsets.ModelViewSet):
        queryset = Invoice.objects.all()

        def get_queryset(self):
            return Invoice.objects.filter(owner=self.request.user)

        def retrieve(self, request, pk=None):
            return qs.get(pk=pk)

    return Inner
"
    );
    assert_eq!(count(&view), 1);
}

#[test]
fn a_new_view_with_the_same_handler_changes_the_fingerprint() {
    let views = |count: usize| {
        let mut code = VIEW.to_string();
        for number in 1..count {
            code += &format!("\nclass Other{number}(InvoiceViewSet):\n    pass\n");
        }
        let found = findings(&[("models.py", MODELS), ("views.py", &code)]);
        assert_eq!(found.len(), 1, "{found:?}");
        found.into_iter().next().unwrap()
    };
    let (one, two) = (views(1), views(2));
    assert_ne!(one.fingerprint, two.fingerprint);
    let expected =
        compute_finding_fingerprint(&two.check, &two.kind, &two.file, &two.scope, &two.entities);
    assert_eq!(two.fingerprint, expected);
}

#[test]
fn python_finds_the_handler_of_the_first_base_and_its_own_bases() {
    let view = VIEW.replace(LOOKUP, "self.get_object()");
    let mixins = "
class Unsafe:
    def retrieve(self, request, pk=None):
        return Invoice.objects.get(pk=pk)

class Middle(Unsafe):
    pass

class Safe:
    def retrieve(self, request, pk=None):
        return self.get_object()
";
    for (bases, expected) in [("Middle, Safe", 1), ("Safe, Middle", 0)] {
        let view = format!("{view}{mixins}\nclass Combined({bases}, InvoiceViewSet):\n    pass\n");
        let found = findings(&[("models.py", MODELS), ("views.py", &view)]);
        assert_eq!(found.len(), expected, "{bases}: {found:?}");
        // A patch that adds only the combined view must select the finding.
        let names = |finding: &Finding| finding.entities.contains(&"views.Combined".to_string());
        assert!(found.iter().all(names), "{found:?}");
    }
}

#[test]
fn reads_that_do_not_select_objects_restrict_nobody() {
    let start = "    def get_queryset(self):\n";
    let log = "        log(self.request.user)\n        return self.queryset\n";
    assert_eq!(count(&VIEW.replace(start, &format!("{start}{log}"))), 1);
    let options = "        log(self.request.user)
        return Invoice.objects.filter(year=self.request.query_params['year'])
";
    let returned = "        return Invoice.objects.filter(owner=self.request.user)\n";
    assert_eq!(count(&VIEW.replace(returned, options)), 0);
    // Reads that the returned queryset does not use, and other names for the request.
    for (lines, expected) in [
        (
            "req = self.request\n        return Invoice.objects.filter(year=req.query_params['y'])",
            0,
        ),
        (
            "user = self.request.user\n        return Invoice.objects.filter(deleted=False)",
            0,
        ),
        (
            "req = self.request\n        return Invoice.objects.filter(owner=req.user)",
            1,
        ),
        (
            "user = self.request.user\n        found = Invoice.objects.all()\n        found = found.filter(owner=user)\n        return found",
            1,
        ),
        (
            "r = self.request\n        req = r\n        return Invoice.objects.filter(year=req.query_params['y'])",
            0,
        ),
        (
            "if self.request.user.is_staff:\n            log('staff')\n        return Invoice.objects.filter(deleted=False)",
            0,
        ),
        (
            "return Invoice.objects.filter(owner=owner_of(self.request))",
            1,
        ),
    ] {
        let view = VIEW.replace(returned, &format!("        {lines}\n"));
        assert_eq!(count(&view), expected, "{lines}");
    }
    let only = VIEW.replace(
        "        return Invoice.objects.filter(owner=self.request.user)\n",
        log,
    );
    assert_eq!(count(&only), 0);
    // The attribute is not used, so nothing restricts its model.
    let other = VIEW
        .replace("queryset = Invoice.objects", "queryset = Country.objects")
        .replace(LOOKUP, "Country.objects.get(pk=pk)");
    assert_eq!(count(&other), 0);
}

#[test]
fn each_lookup_of_a_handler_is_reported() {
    let lookups =
        format!("{LOOKUP}\n        other = Invoice.objects.get(pk=request.data['other'])");
    assert_eq!(with_lookup(&lookups), 2);
}

#[test]
fn handlers_are_recognized_by_their_decorator() {
    let import = "import action";
    let alias = VIEW
        .replace(import, "import action as endpoint")
        .replace("@action", "@endpoint");
    assert_eq!(count(&alias), 1);
    let other = VIEW.replace(
        "from rest_framework.decorators import action",
        "from transactions import action",
    );
    assert_eq!(count(&other), 0);
}

#[test]
fn a_handler_from_a_mixin_is_checked_with_the_view_that_uses_it() {
    let mixin = "
from models import Invoice

class Retrieve:
    def retrieve(self, request, pk=None):
        return Invoice.objects.get(pk=pk)
";
    let view = VIEW
        .replace(
            "(viewsets.ModelViewSet)",
            "(Retrieve, viewsets.ModelViewSet)",
        )
        .replace("from models", "from mixin import Retrieve\nfrom models")
        .replace(LOOKUP, "self.get_object()");
    let files = [
        ("models.py", MODELS),
        ("mixin.py", mixin),
        ("views.py", &view),
    ];
    let found = findings(&files);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].file, "mixin.py");
}

#[test]
fn an_inherited_queryset_counts() {
    let base = "
from rest_framework import generics
from models import Invoice

class OwnInvoices(generics.GenericAPIView):
    def get_queryset(self):
        return Invoice.objects.filter(owner=self.request.user)
";
    let view = "
from base import OwnInvoices
from models import Invoice

class InvoiceView(OwnInvoices):
    def delete(self, request, invoice_id):
        Invoice.objects.get(id=invoice_id).delete()
";
    let files = [("models.py", MODELS), ("base.py", base), ("views.py", view)];
    let found = findings(&files);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].evidence[0].file, "base.py");
    // A method that no request reaches directly.
    let helper = view.replace("def delete(", "def load(");
    let files = [
        ("models.py", MODELS),
        ("base.py", base),
        ("views.py", &helper),
    ];
    assert_eq!(findings(&files).len(), 0);
}
