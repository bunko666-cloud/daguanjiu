use std::io;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use daguanjiu_core::audit::{audit_link, audit_verify, AuditEntry};
use daguanjiu_core::cert::{ca_keygen, issue_cert, member_keygen, revoke_list_sign, verify_cert};
use daguanjiu_core::directive::{sign_directive, verify_directive};
use daguanjiu_core::multisig::{proposal_create, proposal_sign, proposal_verify};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use serde::{Deserialize, Serialize};
use serde_json::{json, to_value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RosterEntry {
    pub subject_id: String,
    pub display_name: String,
    pub role: String,
    pub dept: String,
    pub serial: String,
    pub verified: bool,
    pub revoked: bool,
    pub status_label: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalSummary {
    pub proposal_id: String,
    pub action: String,
    pub amount_twd: i64,
    pub approve_count: usize,
    pub threshold: i32,
    pub total_roles: usize,
    pub approved: bool,
    pub reason: String,
    pub signers_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditDisplayRow {
    pub seq: usize,
    pub event: String,
    pub actor: String,
    pub verdict: String,
    pub hash_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardState {
    pub org: String,
    pub active_pane: usize,
    pub roster: Vec<RosterEntry>,
    pub proposals: Vec<ProposalSummary>,
    pub audit_rows: Vec<AuditDisplayRow>,
    pub audit_chain_valid: bool,
    pub audit_head_hash: String,
    pub selected_roster: usize,
    pub selected_proposal: usize,
    pub selected_audit: usize,
}

impl DashboardState {
    /// Build a live cryptographically verified demo state using real Hybrid PQC keys,
    /// certificates, CRL, fake-CEO attack, 2-of-3 multi-sig approval, and BLAKE3 audit chain.
    pub fn build_demo() -> Result<Self, String> {
        let now: i64 = 1_798_000_000;
        let org = "Seabreeze Holdings (Taipei / Tokyo / SG)";
        let ca = ca_keygen(org, "root-2026").map_err(|e| e.to_string())?;
        let fake_ca = ca_keygen(org, "attacker-root").map_err(|e| e.to_string())?;

        let ceo = member_keygen("emp-ceo", "Qiwen (CEO)", "CEO", "Executive", "ceo-v1")
            .map_err(|e| e.to_string())?;
        let cfo = member_keygen("emp-cfo", "Shufen (CFO)", "CFO", "Finance", "cfo-v1")
            .map_err(|e| e.to_string())?;
        let ctrl = member_keygen(
            "emp-ctrl",
            "Lin (Ex-Controller)",
            "CONTROLLER",
            "Finance",
            "ctrl-v1",
        )
        .map_err(|e| e.to_string())?;
        let scammer = member_keygen("ext-scam", "Fake CEO (LINE)", "CEO", "Unknown", "scam-v1")
            .map_err(|e| e.to_string())?;

        let ceo_cert = to_value(
            issue_cert(
                &ca.sk, org, "emp-ceo", "Qiwen (CEO)", "CEO", "Executive", &ceo.pk,
                100_000_000, now - 86400, now + 86400 * 180, "ser-ceo-001",
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let cfo_cert = to_value(
            issue_cert(
                &ca.sk, org, "emp-cfo", "Shufen (CFO)", "CFO", "Finance", &cfo.pk,
                50_000_000, now - 86400, now + 86400 * 180, "ser-cfo-002",
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let ctrl_cert = to_value(
            issue_cert(
                &ca.sk, org, "emp-ctrl", "Lin (Ex-Controller)", "CONTROLLER", "Finance", &ctrl.pk,
                20_000_000, now - 86400, now + 86400 * 180, "ser-ctrl-003",
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let fake_cert = to_value(
            issue_cert(
                &fake_ca.sk, org, "ext-scam", "Fake CEO (LINE)", "CEO", "Unknown", &scammer.pk,
                100_000_000, now - 3600, now + 86400, "ser-fake-999",
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

        let crl = to_value(
            revoke_list_sign(&ca.sk, org, vec!["ser-ctrl-003".into()], now, 1)
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

        let mut roster = Vec::new();
        for cert_val in [&ceo_cert, &cfo_cert, &ctrl_cert, &fake_cert] {
            let v = verify_cert(cert_val, &ca.pk, now, Some(&crl));
            let status_label = if v.valid {
                "VERIFIED".to_string()
            } else if v.revoked {
                "ALERT: REVOKED".to_string()
            } else {
                "ALERT: IMPERSONATOR".to_string()
            };
            roster.push(RosterEntry {
                subject_id: v.subject_id,
                display_name: v.display_name,
                role: v.role,
                dept: v.dept,
                serial: v.serial,
                verified: v.valid,
                revoked: v.revoked,
                status_label,
                detail: v.reason,
            });
        }

        // Proposal 1: 2-of-3 Wire Account Change (APPROVED by CFO + CEO)
        let prop1 = to_value(
            proposal_create(
                "PROP-WIRE-2026-01",
                "WIRE_ACCOUNT_CHANGE",
                &json!({"subsidiary": "Tokyo-JP", "bank": "MUFG", "new_acct": "0012-8899"}),
                2,
                vec!["CEO".into(), "CFO".into(), "CONTROLLER".into()],
                12_000_000,
                now - 300,
                now + 3600,
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p1_cfo = to_value(
            proposal_sign(&prop1, &cfo.sk, &cfo_cert, "APPROVE", now - 60, "Verified with MUFG")
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p1_ceo = to_value(
            proposal_sign(&prop1, &ceo.sk, &ceo_cert, "APPROVE", now - 30, "Co-signed")
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p1_res = proposal_verify(&prop1, &json!([p1_cfo, p1_ceo]), &ca.pk, now, Some(&crl));

        // Proposal 2: Pending 1-of-3 Treasury Release (only CFO signed so far, revoked controller rejected)
        let prop2 = to_value(
            proposal_create(
                "PROP-TREASURY-02",
                "TREASURY_RELEASE",
                &json!({"subsidiary": "Singapore-SG", "purpose": "Q4 Dividend"}),
                2,
                vec!["CEO".into(), "CFO".into(), "CONTROLLER".into()],
                25_000_000,
                now - 120,
                now + 3600,
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p2_cfo = to_value(
            proposal_sign(&prop2, &cfo.sk, &cfo_cert, "APPROVE", now - 20, "CFO approved")
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p2_revoked = to_value(
            proposal_sign(&prop2, &ctrl.sk, &ctrl_cert, "APPROVE", now - 10, "Ex-controller")
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p2_res =
            proposal_verify(&prop2, &json!([p2_cfo, p2_revoked]), &ca.pk, now, Some(&crl));

        let proposals = vec![
            ProposalSummary {
                proposal_id: p1_res.proposal_id.clone(),
                action: "WIRE_ACCOUNT_CHANGE".to_string(),
                amount_twd: 12_000_000,
                approve_count: p1_res.approve_count,
                threshold: p1_res.threshold,
                total_roles: 3,
                approved: p1_res.approved,
                reason: p1_res.reason.clone(),
                signers_summary: "Shufen(CFO) + Qiwen(CEO)".to_string(),
            },
            ProposalSummary {
                proposal_id: p2_res.proposal_id.clone(),
                action: "TREASURY_RELEASE".to_string(),
                amount_twd: 25_000_000,
                approve_count: p2_res.approve_count,
                threshold: p2_res.threshold,
                total_roles: 3,
                approved: p2_res.approved,
                reason: p2_res.reason.clone(),
                signers_summary: "Shufen(CFO) [1 revoked blocked]".to_string(),
            },
        ];

        // Directives & BLAKE3 Audit Chain
        let scam_dir = to_value(
            sign_directive(
                &scammer.sk,
                &fake_cert,
                "WIRE_ACCOUNT_CHANGE",
                &json!({"urgent": true, "acct": "SCAM-0000"}),
                "nonce-fake-1",
                now - 100,
                now + 300,
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let scam_verdict = verify_directive(&scam_dir, &ca.pk, now, Some(&crl), "CEO");

        let real_dir = to_value(
            sign_directive(
                &ceo.sk,
                &ceo_cert,
                "VENDOR_ONBOARD",
                &json!({"vendor": "Osaka-ColdChain"}),
                "nonce-ceo-1",
                now - 50,
                now + 300,
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let real_verdict = verify_directive(&real_dir, &ca.pk, now, Some(&crl), "CEO");

        let records = vec![
            (
                "DIRECTIVE_BLOCKED",
                "ext-scam (Fake CEO)",
                format!("REJECTED ({})", scam_verdict.reason),
                json!({"event": "DIRECTIVE_BLOCKED", "reason": scam_verdict.reason}),
            ),
            (
                "DIRECTIVE_VERIFIED",
                "emp-ceo (Qiwen)",
                format!("VERIFIED ({})", real_verdict.reason),
                json!({"event": "DIRECTIVE_VERIFIED", "action": "VENDOR_ONBOARD"}),
            ),
            (
                "MULTISIG_APPROVED",
                "PROP-WIRE-2026-01",
                format!("APPROVED ({}/{})", p1_res.approve_count, p1_res.threshold),
                json!({"event": "MULTISIG_APPROVED", "proposal_id": p1_res.proposal_id}),
            ),
        ];

        let mut prev = "GENESIS".to_string();
        let mut chain_entries = Vec::new();
        let mut audit_rows = Vec::new();
        for (idx, (evt, actor, verdict, rec)) in records.into_iter().enumerate() {
            let h = audit_link(&prev, &rec, "dgj-audit-v1");
            audit_rows.push(AuditDisplayRow {
                seq: idx + 1,
                event: evt.to_string(),
                actor: actor.to_string(),
                verdict,
                hash_prefix: h[..16].to_string(),
            });
            chain_entries.push(AuditEntry {
                prev_hash: prev,
                record: rec,
                hash: h.clone(),
            });
            prev = h;
        }
        let chain_res = audit_verify(&chain_entries, "dgj-audit-v1");

        Ok(DashboardState {
            org: org.to_string(),
            active_pane: 0,
            roster,
            proposals,
            audit_rows,
            audit_chain_valid: chain_res.valid,
            audit_head_hash: chain_res.head_hash.unwrap_or_default(),
            selected_roster: 0,
            selected_proposal: 0,
            selected_audit: 0,
        })
    }

    pub fn next_pane(&mut self) {
        self.active_pane = (self.active_pane + 1) % 3;
    }

    pub fn prev_pane(&mut self) {
        self.active_pane = (self.active_pane + 2) % 3;
    }

    pub fn move_down(&mut self) {
        match self.active_pane {
            0 if !self.roster.is_empty() => {
                self.selected_roster = (self.selected_roster + 1) % self.roster.len();
            }
            1 if !self.proposals.is_empty() => {
                self.selected_proposal = (self.selected_proposal + 1) % self.proposals.len();
            }
            2 if !self.audit_rows.is_empty() => {
                self.selected_audit = (self.selected_audit + 1) % self.audit_rows.len();
            }
            _ => {}
        }
    }

    pub fn move_up(&mut self) {
        match self.active_pane {
            0 if !self.roster.is_empty() => {
                self.selected_roster =
                    (self.selected_roster + self.roster.len() - 1) % self.roster.len();
            }
            1 if !self.proposals.is_empty() => {
                self.selected_proposal =
                    (self.selected_proposal + self.proposals.len() - 1) % self.proposals.len();
            }
            2 if !self.audit_rows.is_empty() => {
                self.selected_audit =
                    (self.selected_audit + self.audit_rows.len() - 1) % self.audit_rows.len();
            }
            _ => {}
        }
    }
}

pub fn render_dashboard(frame: &mut Frame, state: &DashboardState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(12),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " DAGUANJIU v0.1.0 ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {}  |  Hybrid PQC Ed25519+ML-DSA-65  |  XMPP-Ready JSON",
            state.org
        )),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Crested Serpent Eagle — Anti-Impersonation & Multi-Sig Console"),
    );
    frame.render_widget(header, outer[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(outer[1]);

    render_roster_pane(frame, body[0], state);
    render_multisig_pane(frame, body[1], state);
    render_audit_pane(frame, body[2], state);

    let footer = Paragraph::new(
        " [Tab / Left / Right] Switch Pane   [Up / Down / j / k] Select   [q / Esc] Quit ",
    )
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, outer[2]);
}

fn pane_border_style(active: bool) -> Style {
    if active {
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    }
}

fn render_roster_pane(frame: &mut Frame, area: Rect, state: &DashboardState) {
    let items: Vec<ListItem> = state
        .roster
        .iter()
        .map(|r| {
            let badge_style = if r.verified {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            };
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(format!("[{}] ", r.status_label), badge_style),
                    Span::raw(format!("{} ({})", r.display_name, r.role)),
                ]),
                Line::from(Span::styled(
                    format!("  serial={}  reason={}", r.serial, r.detail),
                    Style::default().fg(Color::Gray),
                )),
            ])
        })
        .collect();

    let mut list_state = ListState::default();
    if !state.roster.is_empty() {
        list_state.select(Some(state.selected_roster));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(state.active_pane == 0))
                .title("1. Identity & CRL Roster"),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));

    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_multisig_pane(frame: &mut Frame, area: Rect, state: &DashboardState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pane_border_style(state.active_pane == 1))
        .title("2. M-of-N Multi-Sig Approvals");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(
            state
                .proposals
                .iter()
                .map(|_| Constraint::Length(6))
                .chain(std::iter::once(Constraint::Min(0)))
                .collect::<Vec<_>>(),
        )
        .split(inner);

    for (idx, p) in state.proposals.iter().enumerate() {
        if idx >= chunks.len() {
            break;
        }
        let sub = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Length(2)])
            .split(chunks[idx]);

        let status_tag = if p.approved { "APPROVED" } else { "PENDING" };
        let tag_color = if p.approved { Color::Green } else { Color::Yellow };
        let title_style = if idx == state.selected_proposal && state.active_pane == 1 {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };

        let info = Paragraph::new(vec![
            Line::from(vec![
                Span::styled(format!("{} ", p.proposal_id), title_style),
                Span::styled(
                    format!("[{}]", status_tag),
                    Style::default().fg(tag_color).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(format!(
                "{} | TWD {} | {}",
                p.action, p.amount_twd, p.signers_summary
            )),
        ])
        .wrap(Wrap { trim: true });
        frame.render_widget(info, sub[0]);

        let ratio = if p.total_roles == 0 {
            0.0
        } else {
            (p.approve_count as f64 / p.total_roles as f64).clamp(0.0, 1.0)
        };
        let gauge = Gauge::default()
            .gauge_style(Style::default().fg(tag_color))
            .ratio(ratio)
            .label(format!(
                "{}/{} signed (threshold {})",
                p.approve_count, p.total_roles, p.threshold
            ));
        frame.render_widget(gauge, sub[1]);
    }
}

fn render_audit_pane(frame: &mut Frame, area: Rect, state: &DashboardState) {
    let chain_badge = if state.audit_chain_valid {
        "BLAKE3 CHAIN: INTACT"
    } else {
        "BLAKE3 CHAIN: BROKEN"
    };
    let badge_color = if state.audit_chain_valid {
        Color::Green
    } else {
        Color::Red
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pane_border_style(state.active_pane == 2))
        .title("3. Directives & BLAKE3 Audit");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(4)])
        .split(inner);

    let head_short = if state.audit_head_hash.len() >= 16 {
        &state.audit_head_hash[..16]
    } else {
        &state.audit_head_hash
    };
    let banner = Paragraph::new(vec![
        Line::from(Span::styled(
            chain_badge,
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("Head: {}...", head_short)),
    ]);
    frame.render_widget(banner, chunks[0]);

    let items: Vec<ListItem> = state
        .audit_rows
        .iter()
        .map(|row| {
            ListItem::new(vec![
                Line::from(format!("#{} {} ({})", row.seq, row.event, row.actor)),
                Line::from(Span::styled(
                    format!("  {} | {}", row.verdict, row.hash_prefix),
                    Style::default().fg(Color::Gray),
                )),
            ])
        })
        .collect();

    let mut list_state = ListState::default();
    if !state.audit_rows.is_empty() {
        list_state.select(Some(state.selected_audit));
    }

    let list = List::new(items).highlight_style(Style::default().bg(Color::DarkGray));
    frame.render_stateful_widget(list, chunks[1], &mut list_state);
}

pub fn run_tui(mut state: DashboardState) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("failed to enable raw mode: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| format!("failed to enter alternate screen: {e}"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| format!("terminal init failed: {e}"))?;

    let loop_res = (|| -> Result<(), String> {
        loop {
            terminal
                .draw(|f| render_dashboard(f, &state))
                .map_err(|e| format!("draw error: {e}"))?;

            if event::poll(Duration::from_millis(200)).map_err(|e| e.to_string())? {
                if let Event::Key(key) = event::read().map_err(|e| e.to_string())? {
                    if key.kind == KeyEventKind::Press {
                        match key.code {
                            KeyCode::Char('q') | KeyCode::Esc => break,
                            KeyCode::Tab | KeyCode::Right => state.next_pane(),
                            KeyCode::BackTab | KeyCode::Left => state.prev_pane(),
                            KeyCode::Down | KeyCode::Char('j') => state.move_down(),
                            KeyCode::Up | KeyCode::Char('k') => state.move_up(),
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    loop_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn tui_renders_three_panes_with_live_pqc_demo_state() {
        let mut state = DashboardState::build_demo().expect("demo state should build");
        assert!(state.audit_chain_valid);
        assert_eq!(state.roster.len(), 4);
        assert_eq!(state.proposals.len(), 2);
        assert!(state.proposals[0].approved);
        assert!(!state.proposals[1].approved);

        let backend = TestBackend::new(130, 34);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|f| render_dashboard(f, &state))
            .expect("draw succeeds");

        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                rendered.push_str(buf[(x, y)].symbol());
            }
            rendered.push('\n');
        }

        assert!(rendered.contains("DAGUANJIU v0.1.0"), "missing header");
        assert!(rendered.contains("VERIFIED"), "missing verified badge");
        assert!(rendered.contains("ALERT"), "missing alert badge");
        assert!(rendered.contains("APPROVED"), "missing approved proposal");
        assert!(rendered.contains("2/3 signed"), "missing 2/3 gauge label");
        assert!(rendered.contains("BLAKE3 CHAIN: INTACT"), "missing BLAKE3 status");

        // Exercise pane navigation
        state.next_pane();
        state.move_down();
        state.prev_pane();
        state.move_up();
    }
}
