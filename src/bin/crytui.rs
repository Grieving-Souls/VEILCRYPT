use crossterm::event;
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{self, Write};
use std::sync::mpsc;
use std::time::Duration;
use veilcrypt::tui::{self, App};

fn main() {
    if let Err(error) = run() {
        eprintln!("crytui: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    enable_raw_mode()?;
    let result = (|| -> io::Result<()> {
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        crossterm::execute!(stdout, crossterm::event::EnableMouseCapture)?;
        stdout.flush()?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.hide_cursor()?;
        let mut app = App::new();
        let (sender, receiver) = mpsc::channel();

        loop {
            terminal.draw(|frame| tui::draw(&mut app, frame))?;
            while let Ok(result) = receiver.try_recv() {
                app.complete(result);
            }
            if app.should_quit() {
                break;
            }
            if event::poll(Duration::from_millis(100))? {
                if let Some(event) = event::read().ok() {
                    tui::handle_event(&mut app, event);
                }
            }
            if let Some(operation) = app.take_operation() {
                tui::spawn_worker(sender.clone(), operation);
            }
        }
        Ok(())
    })();

    let cleanup = (|| -> io::Result<()> {
        disable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, crossterm::event::DisableMouseCapture)?;
        execute!(stdout, LeaveAlternateScreen)?;
        stdout.flush()?;
        Ok(())
    })();
    result.and(cleanup)
}
