use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Background, Border, Color, Element, Fill, Font, Padding, Theme};
use oksudo_core::process::is_root_target;

use super::{ApprovalContext, MUTED_TEXT, Message};

fn meta_row<'a>(label: &'static str, value: impl text::IntoFragment<'a>) -> Element<'a, Message> {
    row![
        text(label).size(13).color(MUTED_TEXT).width(76),
        text(value).size(13),
    ]
    .spacing(8)
    .into()
}

fn metadata_box(ctx: &ApprovalContext) -> Element<'_, Message> {
    container(
        column![
            meta_row("Caller", format!("{} ({})", ctx.caller_chain, ctx.pid)),
            meta_row("Account", format!("{}@{}", ctx.user, ctx.host)),
            meta_row("Directory", ctx.cwd.as_str()),
        ]
        .spacing(6),
    )
    .width(Fill)
    .padding(12)
    .style(container::rounded_box)
    .into()
}

pub(crate) fn view(
    ctx: &ApprovalContext,
    allow_enabled: bool,
    remaining_secs: u64,
) -> Element<'_, Message> {
    let is_root = is_root_target(&ctx.target_user);

    let badge_bg = if is_root {
        Color::from_rgb8(185, 28, 28)
    } else {
        Color::from_rgb8(37, 99, 235)
    };

    let target_badge = container(
        text(format!("as {}", ctx.target_user))
            .size(13)
            .color(Color::WHITE),
    )
    .padding(Padding::from([3, 10]))
    .style(move |_theme: &Theme| container::Style {
        background: Some(Background::Color(badge_bg)),
        border: Border {
            radius: 12.0.into(),
            ..Border::default()
        },
        ..container::Style::default()
    });

    let header = row![
        text("Privileged Access Requested").size(19),
        space::horizontal(),
        target_badge,
    ]
    .align_y(Alignment::Center);

    let command_box = container(
        scrollable(
            text(&ctx.command)
                .font(Font::MONOSPACE)
                .size(14)
                .color(Color::from_rgb8(226, 232, 240))
                .width(Fill),
        )
        .width(Fill)
        .height(Fill)
        .spacing(8),
    )
    .width(Fill)
    .height(Fill)
    .padding(12)
    .style(|_theme: &Theme| container::Style {
        background: Some(Background::Color(Color::from_rgb8(15, 23, 42))),
        border: Border {
            color: Color::from_rgb8(51, 65, 85),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    });

    let deny_btn = button(text("Deny (Esc)").size(14))
        .padding(Padding::from([9, 18]))
        .style(button::secondary)
        .on_press(Message::Deny);

    let mut allow_btn = button(text("Allow (Alt+Y)").size(14))
        .padding(Padding::from([9, 20]))
        .style(if is_root {
            button::danger
        } else {
            button::primary
        });
    if allow_enabled {
        allow_btn = allow_btn.on_press(Message::Allow);
    }

    let footer = row![
        text(format!("Auto-deny in {remaining_secs}s"))
            .size(12)
            .color(MUTED_TEXT),
        space::horizontal(),
        deny_btn,
        allow_btn,
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    container(
        column![
            header,
            metadata_box(ctx),
            text(ctx.command_label.as_str()).size(12).color(MUTED_TEXT),
            command_box,
            footer,
        ]
        .spacing(10)
        .height(Fill),
    )
    .padding(20)
    .width(Fill)
    .height(Fill)
    .into()
}
