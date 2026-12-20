use iced::widget::{button, column, container, row, space, text, text_input};
use iced::{Alignment, Color, Element, Fill, Padding};

use super::{MUTED_TEXT, Message, passphrase_input_id};

pub(crate) fn view<'a>(
    key_label: &'a str,
    input: &'a str,
    remaining_secs: u64,
    inline_error: Option<&'a str>,
) -> Element<'a, Message> {
    let input_widget = text_input("Enter passphrase...", input)
        .id(passphrase_input_id())
        .secure(true)
        .padding(10)
        .size(14)
        .on_input(Message::PassphraseChanged)
        .on_submit(Message::SubmitPassphrase);

    let mut body = column![
        text("Unlock Credential").size(19),
        text(format!("Enter passphrase for {key_label}"))
            .size(13)
            .color(MUTED_TEXT),
        input_widget,
    ]
    .spacing(12);

    if let Some(err) = inline_error {
        body = body.push(text(err).size(13).color(Color::from_rgb8(248, 113, 113)));
    }

    let cancel_btn = button(text("Cancel (Esc)").size(14))
        .padding(Padding::from([9, 18]))
        .style(button::secondary)
        .on_press(Message::CancelPassphrase);

    let unlock_btn = button(text("Unlock").size(14))
        .padding(Padding::from([9, 20]))
        .style(button::primary)
        .on_press(Message::SubmitPassphrase);

    let footer = row![
        text(format!("Timeout in {remaining_secs}s"))
            .size(12)
            .color(MUTED_TEXT),
        space::horizontal(),
        cancel_btn,
        unlock_btn,
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    container(
        column![body, space::vertical(), footer]
            .spacing(12)
            .height(Fill),
    )
    .padding(20)
    .width(Fill)
    .height(Fill)
    .into()
}
