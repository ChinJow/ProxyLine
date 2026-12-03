fn main() {
    // fluent-dark keeps the few std widgets we use (ListView/ScrollView scrollbars) dark.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/app.slint", config).expect("slint compile");
}
