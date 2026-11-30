//! F8.8 — JUnit XML report generation for `fitshc test --junit <path>`.
//!
//! BUILD-TEST-PLAN T1 (§10.3): `render` consumes a WHOLE run — one
//! `<testsuite>` per test file, one `<testcase>` per test root — so a
//! multi-file pack produces one document carrying every suite (the old
//! per-file render let each file overwrite the report). Lock mismatches and
//! file-level errors become failing cases of their file's suite:
//!
//! - lock mismatch → one `name="lock"` `<failure>` case (the mismatch
//!   details in the message);
//! - file-level error (prepare / prelude / lock IO failure) → one
//!   `<error>` case.
//!
//! Hand-written serialization (no new dependencies). The schema is the shape
//! CI consumers (GitHub Actions JUnit viewers, GitLab, Jenkins) accept:
//!
//! ```xml
//! <?xml version="1.0" encoding="UTF-8"?>
//! <testsuites name="fitshc" tests="3" failures="1" errors="1" time="0.013">
//!   <testsuite name="smoke.test.fitsh" tests="2" failures="1" errors="0"
//!              skipped="0" time="0.012">
//!     <testcase classname="smoke" name="add_ok" time="0.001"/>
//!     <testcase classname="smoke" name="add_zero_revert" time="0.001">
//!       <failure message="require failed: 0">require failed: 0</failure>
//!     </testcase>
//!   </testsuite>
//!   <testsuite name="broken.test.fitsh" tests="1" failures="0" errors="1"
//!              skipped="0" time="0.001">
//!     <testcase classname="" name="error" time="0.001">
//!       <error message="reading state.json: No such file">…</error>
//!     </testcase>
//!   </testsuite>
//! </testsuites>
//! ```
//!
//! `classname` is the section (`sec` of `sec::root`), `name` the root.
//! Times are seconds with millisecond resolution (3 decimals).

/// One test root as it appears in the report.
pub struct Case {
    /// `section::root` (the lock id's base form).
    pub id: String,
    /// Failure text; `None` = passed.
    pub failure: Option<String>,
    /// Wall-clock duration in milliseconds.
    pub time_ms: u128,
}

/// One test file's suite input (BUILD-TEST-PLAN T1: `render` takes the whole
/// run; every file is one `<testsuite>`).
pub struct Suite {
    /// The entry file (the suite name).
    pub name: String,
    /// Per-root cases.
    pub cases: Vec<Case>,
    /// Lock mismatch details — rendered as one `name="lock"` `<failure>`
    /// case; `None` = the lock matched.
    pub lock_failure: Option<String>,
    /// File-level error — rendered as one `<error>` case; `None` = the run
    /// produced comparable results.
    pub error: Option<String>,
    /// Whole-file wall clock in milliseconds (the suite `time`).
    pub time_ms: u128,
}

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // XML 1.0 cannot represent most control characters; keep the
            // report well-formed by dropping them (failure texts are
            // human-readable already).
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' && c != '\r' => {}
            other => out.push(other),
        }
    }
    out
}

fn secs(ms: u128) -> String {
    format!("{:.3}", ms as f64 / 1000.0)
}

/// Render one WHOLE run's JUnit document: one `<testsuite>` per file.
pub fn render(suites: &[Suite]) -> String {
    let suite_counts = |s: &Suite| {
        let extra = usize::from(s.lock_failure.is_some()) + usize::from(s.error.is_some());
        let failed_cases = s.cases.iter().filter(|c| c.failure.is_some()).count();
        (
            s.cases.len() + extra,
            failed_cases + usize::from(s.lock_failure.is_some()),
            usize::from(s.error.is_some()),
        )
    };
    let total_ms: u128 = suites.iter().map(|s| s.time_ms).sum();
    let (tests, failures, errors) = suites
        .iter()
        .map(suite_counts)
        .fold((0usize, 0usize, 0usize), |acc, x| {
            (acc.0 + x.0, acc.1 + x.1, acc.2 + x.2)
        });
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str(&format!(
        "<testsuites name=\"fitshc\" tests=\"{}\" failures=\"{}\" errors=\"{}\" time=\"{}\">\n",
        tests,
        failures,
        errors,
        secs(total_ms)
    ));
    for s in suites {
        let (tests, failures, errors) = suite_counts(s);
        x.push_str(&format!(
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"0\" time=\"{}\">\n",
            esc(&s.name),
            tests,
            failures,
            errors,
            secs(s.time_ms)
        ));
        for c in &s.cases {
            let (classname, name) = match c.id.split_once("::") {
                Some((s, r)) => (s, r),
                None => ("", c.id.as_str()),
            };
            match &c.failure {
                None => x.push_str(&format!(
                    "    <testcase classname=\"{}\" name=\"{}\" time=\"{}\"/>\n",
                    esc(classname),
                    esc(name),
                    secs(c.time_ms)
                )),
                Some(f) => {
                    x.push_str(&format!(
                        "    <testcase classname=\"{}\" name=\"{}\" time=\"{}\">\n",
                        esc(classname),
                        esc(name),
                        secs(c.time_ms)
                    ));
                    x.push_str(&format!(
                        "      <failure message=\"{}\">{}</failure>\n",
                        esc(f),
                        esc(f)
                    ));
                    x.push_str("    </testcase>\n");
                }
            }
        }
        if let Some(detail) = &s.lock_failure {
            x.push_str(&format!(
                "    <testcase classname=\"\" name=\"lock\" time=\"{}\">\n",
                secs(s.time_ms)
            ));
            x.push_str(&format!(
                "      <failure message=\"{}\">{}</failure>\n",
                esc(detail),
                esc(detail)
            ));
            x.push_str("    </testcase>\n");
        }
        if let Some(err) = &s.error {
            x.push_str(&format!(
                "    <testcase classname=\"\" name=\"error\" time=\"{}\">\n",
                secs(s.time_ms)
            ));
            x.push_str(&format!(
                "      <error message=\"{}\">{}</error>\n",
                esc(err),
                esc(err)
            ));
            x.push_str("    </testcase>\n");
        }
        x.push_str("  </testsuite>\n");
    }
    x.push_str("</testsuites>\n");
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_wellformed_document() {
        let suites = vec![Suite {
            name: "smoke.test.fitsh".into(),
            cases: vec![
                Case {
                    id: "smoke::add_ok".into(),
                    failure: None,
                    time_ms: 3,
                },
                Case {
                    id: "smoke::add_zero".into(),
                    failure: Some("require failed: 0 <&> \"q\"".into()),
                    time_ms: 1,
                },
            ],
            lock_failure: None,
            error: None,
            time_ms: 4,
        }];
        let x = render(&suites);
        assert!(x.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(x.contains("tests=\"2\" failures=\"1\" errors=\"0\""));
        assert!(x.contains("<testcase classname=\"smoke\" name=\"add_ok\" time=\"0.003\"/>"));
        assert!(x.contains("<failure message=\"require failed: 0 &lt;&amp;&gt; &quot;q&quot;\">"));
        assert!(x.trim_end().ends_with("</testsuites>"));
        // Escaping is complete: no raw markup-breaking characters survive.
        assert!(!x.contains("<&>"));
    }

    #[test]
    fn zero_cases_is_still_a_suite() {
        let suites = vec![Suite {
            name: "empty.test.fitsh".into(),
            cases: Vec::new(),
            lock_failure: None,
            error: None,
            time_ms: 0,
        }];
        let x = render(&suites);
        assert!(x.contains("tests=\"0\" failures=\"0\""));
        assert!(x.contains("</testsuite>"));
    }

    /// BUILD-TEST-PLAN T1: every file gets its own `<testsuite>` in one
    /// document; a lock mismatch is a `name="lock"` failure case; a
    /// file-level error is an `<error>` case. Both make the run red.
    #[test]
    fn one_suite_per_file_with_lock_and_error_cases() {
        let suites = vec![
            Suite {
                name: "a.test.fitsh".into(),
                cases: vec![Case {
                    id: "a::ok_root".into(),
                    failure: None,
                    time_ms: 2,
                }],
                lock_failure: Some("line mismatch in [a::ok_root]".into()),
                error: None,
                time_ms: 5,
            },
            Suite {
                name: "b.test.fitsh".into(),
                cases: Vec::new(),
                lock_failure: None,
                error: Some("reading state.json: No such file".into()),
                time_ms: 1,
            },
        ];
        let x = render(&suites);
        assert!(x.contains("<testsuite name=\"a.test.fitsh\""), "{x}");
        assert!(x.contains("<testsuite name=\"b.test.fitsh\""), "{x}");
        // Totals: a carries 1 root + 1 lock case (failure), b carries the
        // error case → tests=3 failures=1 errors=1.
        assert!(
            x.contains("tests=\"3\" failures=\"1\" errors=\"1\""),
            "top totals: {x}"
        );
        assert!(x.contains("name=\"lock\""), "{x}");
        assert!(x.contains("<failure message=\"line mismatch in [a::ok_root]\""));
        assert!(x.contains("name=\"error\""), "{x}");
        assert!(x.contains("<error message=\"reading state.json: No such file\""));
        // The lock case counts as a failure of suite a, not an error; the
        // error case is suite b's error.
        assert!(
            x.contains("<testsuite name=\"a.test.fitsh\" tests=\"2\" failures=\"1\" errors=\"0\"")
        );
        assert!(
            x.contains("<testsuite name=\"b.test.fitsh\" tests=\"1\" failures=\"0\" errors=\"1\"")
        );
    }
}
