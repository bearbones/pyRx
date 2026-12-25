//! `import-side-effects` and Pillow's image size limit.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

/// Lines of `images.py` reported for turning off the limit.
fn reported(images: &str, app: &str) -> Vec<u32> {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("images.py"), images).unwrap();
    fs::write(dir.path().join("app.py"), app).unwrap();
    let options = SourceSelectionOptions {
        project_root: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, Vec::new(), 1).unwrap();
    let config =
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("import-side-effects"))
            .unwrap();
    let report = run_checks(&index, &config, None, None);
    let findings = report.findings.iter();
    let findings = findings.filter(|f| f.kind == "image_limit_disabled");
    findings.map(|f| f.line).collect()
}

const IMPORTER: &str = "from images import load\n";

#[test]
fn an_imported_module_must_not_disable_the_limit() {
    for images in [
        "from PIL import Image\nImage.MAX_IMAGE_PIXELS = None\n",
        "from PIL import Image as pil\npil.MAX_IMAGE_PIXELS = None\n",
        "import PIL.Image\nPIL.Image.MAX_IMAGE_PIXELS = None\n",
    ] {
        assert_eq!(reported(images, IMPORTER), [2], "{images}");
        assert_eq!(reported(images, "import json\n"), [0; 0], "{images}");
    }
    let guarded = "try:\n    from PIL import Image\n    Image.MAX_IMAGE_PIXELS = None\nexcept ImportError:\n    pass\n";
    assert_eq!(reported(guarded, IMPORTER), [3]);
}

#[test]
fn pillow_may_come_from_another_module() {
    let images = "from app import Image\nImage.MAX_IMAGE_PIXELS: int | None = None\n";
    let app = "from PIL import Image\nimport images\n";
    assert_eq!(reported(images, app), [2]);
    let copy = "import app\napp.MAX_IMAGE_PIXELS = None\n";
    let app = "from PIL.Image import MAX_IMAGE_PIXELS\nimport images\n";
    assert_eq!(reported(copy, app), [0; 0]);
}

#[test]
fn other_limits_are_accepted() {
    for body in [
        "Image.MAX_IMAGE_PIXELS = 300_000_000",
        "Image.MAX_IMAGE_PIXELS = None\nImage.MAX_IMAGE_PIXELS: int = 300_000_000",
        "limit = Image.MAX_IMAGE_PIXELS\nImage.MAX_IMAGE_PIXELS = None\nLOGO = Image.open('logo.png')\nImage.MAX_IMAGE_PIXELS = limit",
        "if TRUSTED:\n    Image.MAX_IMAGE_PIXELS = None",
        "if __name__ == '__main__':\n    Image.MAX_IMAGE_PIXELS = None",
        "def load(path):\n    Image.MAX_IMAGE_PIXELS = None",
        "class Settings:\n    pass\nSettings.MAX_IMAGE_PIXELS = None",
    ] {
        let images = format!("from PIL import Image\n{body}\n");
        assert_eq!(reported(&images, IMPORTER), [0; 0], "{body}");
    }
}
