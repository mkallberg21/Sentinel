//! Render a sample weekly report (the email and the in-app view) to files, for review.
//!
//! cargo run --release -p sentinel-core --example weekly_report -- out-dir
//!
//! Writes sample-week.html and .txt (a busy week in a trial) and quiet-week.html. The
//! counts are made up for the sample; the dollar figures use the FTC medians in report.rs.
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::report::{render, week_of, ChannelCounts, Finished, PosedAs, Totals, WeekBody};
use sentinel_core::stage::Stage;

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    std::fs::create_dir_all(&out).expect("out dir");
    let week = week_of(1_796_601_600); // the week of Monday 7 December 2026
    let mut w = WeekBody::new(week);
    w.texts = ChannelCounts { checked: 46, warned: 2, stopped: 3 };
    w.calls = ChannelCounts { checked: 11, warned: 0, stopped: 2 };
    w.emails = ChannelCounts { checked: 132, warned: 1, stopped: 0 };
    w.links = ChannelCounts { checked: 58, warned: 0, stopped: 1 };
    w.chats = ChannelCounts { checked: 214, warned: 2, stopped: 0 };
    w.voice = ChannelCounts { checked: 3, warned: 1, stopped: 0 };
    w.posed_as = PosedAs { bank: 3, government: 1, payment_app: 1 };
    w.furthest_stage = Some(Stage::Ask);
    w.actions_paused = 1;
    let mut prev = WeekBody::new(week - 1);
    prev.texts = ChannelCounts { checked: 39, warned: 1, stopped: 2 };
    prev.calls = ChannelCounts { checked: 9, warned: 0, stopped: 1 };
    let totals = Totals { since_week: week - 3, weeks: 4, checked: 801, flagged: 23, stopped: 15, at_stake: 22_600 };
    let r = render(&Finished { week: w, previous: Some(prev), totals }, Some(4));
    std::fs::write(format!("{out}/sample-week.html"), &r.html).unwrap();
    std::fs::write(format!("{out}/sample-week.txt"), format!("Subject: {}\n\n{}\n", r.subject, r.text)).unwrap();
    let mut q = WeekBody::new(week);
    q.texts = ChannelCounts { checked: 31, warned: 0, stopped: 0 };
    q.emails = ChannelCounts { checked: 97, warned: 0, stopped: 0 };
    let quiet = render(&Finished { week: q, previous: None, totals: Totals::default() }, Some(7));
    std::fs::write(format!("{out}/quiet-week.html"), &quiet.html).unwrap();
    println!("{}\n{}", r.subject, quiet.subject);
}
