//! Session-only shell navigation/theme, separate from the read-only catalog view.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Computers,
    About,
    Settings,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Theme {
    Light,
    #[default]
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiState {
    pub page: Page,
    pub theme: Theme,
}

#[derive(Clone, Copy)]
pub enum Action {
    ShowComputers,
    ShowAbout,
    ShowSettings,
    ToggleTheme,
}

impl UiState {
    pub fn apply(&mut self, action: Action) {
        match action {
            Action::ShowComputers => self.page = Page::Computers,
            Action::ShowAbout => self.page = Page::About,
            Action::ShowSettings => self.page = Page::Settings,
            Action::ToggleTheme => {
                self.theme = match self.theme {
                    Theme::Light => Theme::Dark,
                    Theme::Dark => Theme::Light,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_on_computers_screen_in_dark_theme() {
        let state = UiState::default();
        assert_eq!(state.page, Page::Computers);
        assert_eq!(state.theme, Theme::Dark);
    }

    #[test]
    fn navigation_and_escape_return_preserve_theme() {
        let mut state = UiState::default();
        state.apply(Action::ToggleTheme);
        state.apply(Action::ShowAbout);
        assert_eq!(state.page, Page::About);
        assert_eq!(state.theme, Theme::Light);
        state.apply(Action::ShowComputers);
        state.apply(Action::ShowComputers);
        assert_eq!(state.page, Page::Computers);
        assert_eq!(state.theme, Theme::Light);
    }

    #[test]
    fn toggling_twice_restores_theme_without_navigating() {
        let mut state = UiState::default();
        state.apply(Action::ShowAbout);
        let original = state;
        state.apply(Action::ToggleTheme);
        assert_eq!(state.theme, Theme::Light);
        assert_eq!(state.page, Page::About);
        state.apply(Action::ToggleTheme);
        assert_eq!(state, original);
    }

    #[test]
    fn new_session_does_not_keep_previous_session_state() {
        let mut previous = UiState::default();
        previous.apply(Action::ShowAbout);
        previous.apply(Action::ToggleTheme);
        assert_ne!(previous, UiState::default());
    }
}
