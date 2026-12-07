//! High-impact ANSI terminal dashboard renderer and widgets for Aegix.

#![deny(unsafe_code)]

use crate::error::UiError;
use crate::models::{ExecutiveReport, PostureGrade};
use crate::traits::DashboardRenderer;
use unicode_width::UnicodeWidthChar;

/// Visible width between the two vertical borders of the dashboard box.
const INNER_WIDTH: usize = 78;

#[derive(Clone, Debug)]
pub struct DefaultTerminalDashboard {
    use_color: bool,
}

impl Default for DefaultTerminalDashboard {
    fn default() -> Self {
        Self::new(true)
    }
}

impl DefaultTerminalDashboard {
    pub fn new(use_color: bool) -> Self {
        Self { use_color }
    }

    fn colorize(&self, text: &str, color_code: &str) -> String {
        if self.use_color {
            format!("\x1b[{}m{}\x1b[0m", color_code, text)
        } else {
            text.to_string()
        }
    }

    fn bold(&self, text: &str) -> String {
        if self.use_color {
            format!("\x1b[1m{}\x1b[0m", text)
        } else {
            text.to_string()
        }
    }

    /// Return the display width of `value`, ignoring ANSI SGR sequences.
    fn visible_width(value: &str) -> usize {
        let mut width = 0;
        let mut chars = value.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                continue;
            }
            width += UnicodeWidthChar::width(ch).unwrap_or(0);
        }
        width
    }

    /// Sanitize untrusted text and truncate it to a display width.
    fn fit(value: &str, max_width: usize) -> String {
        let clean = aegix_core::sanitize_terminal(value, max_width.saturating_mul(2).max(1));
        let mut out = String::new();
        let mut width = 0;
        let mut truncated = false;

        for ch in clean.chars() {
            let ch_width = UnicodeWidthChar::width(ch).unwrap_or(0);
            if width + ch_width > max_width {
                truncated = true;
                break;
            }
            out.push(ch);
            width += ch_width;
        }

        if truncated && max_width > 0 {
            while width + 1 > max_width {
                match out.pop() {
                    Some(last) => {
                        width = width.saturating_sub(UnicodeWidthChar::width(last).unwrap_or(0));
                    }
                    None => break,
                }
            }
            out.push('…');
        }

        out
    }

    /// Right-pad `value` to `width` visible columns.
    fn pad_to(value: &str, width: usize) -> String {
        let visible = Self::visible_width(value);
        if visible >= width {
            value.to_string()
        } else {
            format!("{}{}", value, " ".repeat(width - visible))
        }
    }

    /// Render one bordered dashboard row at exactly `INNER_WIDTH` columns.
    fn row(&self, content: &str) -> String {
        format!("│{}│\n", Self::pad_to(content, INNER_WIDTH))
    }

    fn border_line(&self, left: char, right: char) -> String {
        let line = format!("{}{}{}", left, "─".repeat(INNER_WIDTH), right);
        format!("{}\n", self.colorize(&line, "36"))
    }

    fn render_gauge(&self, score: u32, grade: PostureGrade) -> String {
        let filled_blocks = (score as usize / 5).min(20);
        let empty_blocks = 20 - filled_blocks;

        let filled = "■".repeat(filled_blocks);
        let empty = "░".repeat(empty_blocks);

        let color = match grade {
            PostureGrade::A => "32", // Green
            PostureGrade::B => "32",
            PostureGrade::C => "33", // Yellow
            PostureGrade::D => "31", // Red
            PostureGrade::F => "31",
        };

        format!(
            "[{}{}] {}/100 ({})",
            self.colorize(&filled, color),
            self.colorize(&empty, "90"),
            score,
            grade.as_str()
        )
    }
}

impl DashboardRenderer for DefaultTerminalDashboard {
    fn render_dashboard(&self, report: &ExecutiveReport) -> Result<String, UiError> {
        let mut out = String::new();

        // Banner Header
        out.push_str(&self.border_line('┌', '┐'));
        let title = Self::fit(&report.title, INNER_WIDTH - 2);
        out.push_str(&self.row(&format!(" {}", self.bold(&title))));
        let target = Self::fit(&report.target, INNER_WIDTH - 10);
        out.push_str(&self.row(&format!(" Target: {}", self.colorize(&target, "90"))));
        out.push_str(&self.border_line('├', '┤'));

        // KPI Summary Cards
        out.push_str(&self.row("  SECURITY POSTURE SCORE"));
        out.push_str(&self.row(&format!(
            "  {}",
            self.render_gauge(report.posture.score, report.posture.grade)
        )));
        out.push_str(&self.row(""));

        let total = format!("{:<8}", report.total_findings);
        let critical = format!("{:<8}", report.severities.critical);
        let choke = format!("{:<8}", report.attack_choke_points);
        out.push_str(&self.row(&format!(
            "  Total Findings: {} Critical: {} Choke Points: {}",
            self.bold(&total),
            self.colorize(&critical, "31"),
            self.colorize(&choke, "33")
        )));
        out.push_str(&self.border_line('├', '┤'));

        // Severity Breakdown
        out.push_str(&self.row("  SEVERITY SPECTRUM"));
        let critical = format!("{:<6}", report.severities.critical);
        let high = format!("{:<6}", report.severities.high);
        let medium = format!("{:<6}", report.severities.medium);
        let low = format!("{:<6}", report.severities.low);
        let info = format!("{:<6}", report.severities.info);
        out.push_str(&self.row(&format!(
            "  Critical: {} High: {} Medium: {} Low: {} Info: {}",
            self.colorize(&critical, "31"),
            self.colorize(&high, "33"),
            self.colorize(&medium, "33"),
            self.colorize(&low, "34"),
            self.colorize(&info, "90")
        )));
        out.push_str(&self.border_line('├', '┤'));

        // Compliance Status
        out.push_str(&self.row("  REGULATORY COMPLIANCE SCORECARD"));
        for comp in &report.compliance {
            let passed = matches!(comp.status.as_str(), "Passed" | "Compliant" | "Clean");
            let status_tag = if passed {
                self.colorize("[PASS]", "32")
            } else {
                self.colorize("[FAIL]", "31")
            };
            let framework = Self::pad_to(&Self::fit(&comp.framework, 28), 28);
            let requirement = Self::pad_to(&Self::fit(&comp.requirement, 38), 38);
            out.push_str(&self.row(&format!("  {} {} {}", status_tag, framework, requirement)));
        }
        out.push_str(&self.border_line('├', '┤'));

        // Top Vulnerabilities
        out.push_str(&self.row("  TOP IDENTIFIED VULNERABILITIES"));
        if report.top_findings.is_empty() {
            out.push_str(&self.row("  ✅ No security vulnerabilities detected in target."));
        } else {
            for f in report.top_findings.iter().take(5) {
                let sev_badge = match f.severity.as_str() {
                    "Critical" => self.colorize("[CRIT]", "31"),
                    "High" => self.colorize("[HIGH]", "33"),
                    "Medium" => self.colorize("[MED ]", "33"),
                    _ => self.colorize("[LOW ]", "34"),
                };
                let loc = format!("{}:{}", f.file_path, f.line);
                let rule = Self::pad_to(&Self::fit(&f.rule_id, 16), 16);
                let title = Self::pad_to(&Self::fit(&f.title, 24), 24);
                let location = Self::pad_to(&Self::fit(&loc, 22), 22);
                out.push_str(
                    &self.row(&format!("  {} {} {} {}", sev_badge, rule, title, location)),
                );
            }
        }
        out.push_str(&self.border_line('└', '┘'));

        Ok(out)
    }
}
