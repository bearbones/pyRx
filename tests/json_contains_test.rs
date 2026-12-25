//! `json-column-contains`: containment queries on columns that compare text.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

/// Lines of `crud.py` reported for a column declaration and a query.
fn reported(imports: &str, column: &str, query: &str) -> Vec<u32> {
    let models = format!(
        "{imports}\n\n\nclass Tagged:\n    {column}\n\n\nclass Item(Tagged, Base):\n    name = Column(String)\n"
    );
    let crud =
        format!("from models import Item\n\n\ndef find(session, tag):\n    return {query}\n");
    scan(&[
        ("models/__init__.py", "from .item import Item\n"),
        ("models/item.py", &*models),
        ("crud.py", &*crud),
    ])
}

/// Lines reported in a project.
fn scan(files: &[(&str, &str)]) -> Vec<u32> {
    let dir = tempfile::tempdir().unwrap();
    for (path, source) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, Vec::new(), 1).unwrap();
    let config =
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("json-column-contains"))
            .unwrap();
    let report = run_checks(&index, &config, None, None);
    report.findings.iter().map(|f| f.line).collect()
}

const QUERY: &str = "session.query(Item).filter(Item.tags.contains([tag]))";

#[test]
fn containment_on_a_json_column_is_reported() {
    for (imports, column) in [
        ("from sqlalchemy import JSON, Column", "tags = Column(JSON)"),
        (
            "from sqlalchemy import JSON, Column",
            "tags = Column(\"tag_list\", JSON(none_as_null=True), default=list)",
        ),
        (
            "from sqlalchemy.dialects.postgresql import JSON\nfrom sqlalchemy.orm import mapped_column, Mapped",
            "tags: Mapped[list[str]] = mapped_column(JSON, default=list)",
        ),
        ("import sqlalchemy as sa", "tags = sa.Column(sa.JSON)"),
        (
            "from flask_sqlalchemy import SQLAlchemy\n\ndb = SQLAlchemy()",
            "tags = db.Column(db.JSON)",
        ),
        (
            "import flask_sqlalchemy\n\nclass Database(flask_sqlalchemy.SQLAlchemy):\n    pass\n\ndb = Database()",
            "tags = db.Column(db.JSON)",
        ),
        (
            "from sqlalchemy import JSON\nfrom sqlalchemy.orm import mapped_column as mc",
            "tags = mc(JSON)",
        ),
        (
            "from sqlmodel import JSON, Column, Field",
            "tags: list[str] = Field(default_factory=list, sa_column=Column(JSON))",
        ),
    ] {
        assert_eq!(reported(imports, column, QUERY), [5], "{column}");
    }
    let nested = "session.query(Item).filter(Item.tags.contains({\"owner\": {\"id\": tag}}))";
    let imports = "from sqlalchemy import JSON, Column";
    assert_eq!(reported(imports, "tags = Column(JSON)", nested), [5]);
}

#[test]
fn other_columns_are_accepted() {
    for (imports, column) in [
        (
            "from sqlalchemy.dialects.postgresql import JSONB\nfrom sqlalchemy import Column",
            "tags = Column(JSONB)",
        ),
        (
            "from sqlalchemy import JSON, Column\nfrom sqlalchemy.dialects.postgresql import JSONB",
            "tags = Column(JSON().with_variant(JSONB, \"postgresql\"))",
        ),
        (
            "from sqlalchemy import ARRAY, Column, String",
            "tags = Column(ARRAY(String))",
        ),
        (
            "from sqlalchemy import Column, types\n\nclass JSON(types.TypeDecorator):\n    impl = types.Text",
            "tags = Column(JSON)",
        ),
        (
            "import sqlalchemy\nfrom other_orm import db",
            "tags = db.Column(db.JSON)",
        ),
        (
            "from sqlalchemy import JSON, Column\nfrom sqlalchemy.orm import relationship",
            "tags = relationship(\"Tag\")",
        ),
    ] {
        assert_eq!(reported(imports, column, QUERY), [0; 0], "{column}");
    }
}

#[test]
fn text_searches_and_casts_are_accepted() {
    for query in [
        "session.query(Item).filter(Item.tags.contains(tag))",
        "session.query(Item).filter(Item.tags.contains(f'\"{tag}\"'))",
        "session.query(Item).filter(cast(Item.tags, JSONB).contains([tag]))",
        "session.query(Item).filter(Item.name.contains([tag]))",
        "session.query(Item).filter(tag.tags.contains([tag]))",
    ] {
        let imports = "from sqlalchemy import JSON, Column";
        assert_eq!(
            reported(imports, "tags = Column(JSON)", query),
            [0; 0],
            "{query}"
        );
    }
}

#[test]
fn queries_at_module_level_are_reported() {
    let source = "from sqlalchemy import JSON, Column, select\n\nclass Item(Base):\n    tags = Column(JSON)\n\nTAGGED = select(Item).where(Item.tags.contains([\"x\"]))\n";
    assert_eq!(scan(&[("items.py", source)]), [6]);
}

#[test]
fn every_declaration_in_the_bases_must_be_json() {
    let project = |first: &str, second: &str| {
        let source = format!(
            "from sqlalchemy import JSON, Column\nfrom sqlalchemy.dialects.postgresql import JSONB\n\nclass A:\n    tags = Column({first})\n\nclass B(A):\n    pass\n\nclass C:\n    tags = Column({second})\n\nclass Item(B, C):\n    pass\n\ndef find():\n    return Item.tags.contains([1])\n"
        );
        scan(&[("items.py", &source)])
    };
    assert_eq!(project("JSON", "JSON"), [17]);
    assert_eq!(project("JSON", "JSONB"), [0; 0]);
    assert_eq!(project("JSONB", "JSON"), [0; 0]);
}

#[test]
fn a_base_named_through_its_package_is_found() {
    let mixin = "from sqlalchemy import JSON, Column\n\nclass Tagged:\n    tags = Column(JSON)\n";
    let items = "import pkg.mixin\n\nclass Item(pkg.mixin.Tagged):\n    pass\n\ndef find():\n    return Item.tags.contains([1])\n";
    let files = [
        ("pkg/__init__.py", ""),
        ("pkg/mixin.py", mixin),
        ("items.py", items),
    ];
    assert_eq!(scan(&files), [7]);
}

#[test]
fn a_method_that_replaces_the_column_is_accepted() {
    let source = "from sqlalchemy import JSON, Column\nfrom sqlalchemy.dialects.postgresql import JSONB\nfrom sqlalchemy.orm import declared_attr\n\nclass Tagged:\n    tags = Column(JSON)\n\nclass Item(Tagged):\n    @declared_attr\n    def tags(cls):\n        return Column(JSONB)\n\ndef find():\n    return Item.tags.contains([1])\n";
    assert_eq!(scan(&[("items.py", source)]), [0; 0]);
}

#[test]
fn keywords_class_bodies_and_rebound_imports_are_read() {
    let source = "import sqlalchemy as sa\n\nclass Item:\n    tags = sa.Column(sa.JSON)\n\nclass Views:\n    tagged = Item.tags.contains(other=[1])\n\ndef fit():\n    import statsmodels.api as sa\n    return sa\n";
    assert_eq!(scan(&[("items.py", source)]), [7]);
}
