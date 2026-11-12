//! 复刻 docs/assets/render_architecture.py：画出 README 用的架构图。

use ab_glyph::{Font, FontVec, ScaleFont, point};
use image::{Rgba, RgbaImage};
use imageproc::drawing::{draw_filled_circle_mut, draw_filled_rect_mut, draw_line_segment_mut};
use imageproc::rect::Rect;
use std::path::{Path, PathBuf};

const SCALE: i32 = 2;
const W: i32 = 1400;
const H: i32 = 1480;

const BG: Rgba<u8> = Rgba([250, 249, 245, 255]);
const INK: Rgba<u8> = Rgba([20, 20, 19, 255]);
const MUTED: Rgba<u8> = Rgba([108, 106, 100, 255]);
const HAIR: Rgba<u8> = Rgba([230, 223, 216, 255]);
const CARD: Rgba<u8> = Rgba([255, 254, 252, 255]);
const WASH: Rgba<u8> = Rgba([247, 244, 240, 255]);
const PRIMARY: Rgba<u8> = Rgba([204, 120, 92, 255]);
const PRIMARY_DIM: Rgba<u8> = Rgba([204, 120, 92, 36]);

struct Fonts {
    latin: FontVec,
    latin_bold: FontVec,
    cjk: FontVec,
    cjk_bold: FontVec,
}

fn s(n: i32) -> i32 {
    n * SCALE
}

fn sf(n: f32) -> f32 {
    n * SCALE as f32
}

fn load_first(paths: &[&str]) -> Option<FontVec> {
    for path in paths {
        let Ok(bytes) = std::fs::read(path) else { continue };
        if let Ok(font) = FontVec::try_from_vec(bytes) {
            eprintln!("字体 {path}");
            return Some(font);
        }
    }
    None
}

fn load_fonts() -> Fonts {
    let latin = load_first(&[
        "/usr/share/fonts/truetype/lato/Lato-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
    ]);
    let latin_bold = load_first(&[
        "/usr/share/fonts/truetype/lato/Lato-Bold.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
    ]);
    let cjk = load_first(&[
        "/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
    ]);
    let cjk_bold = load_first(&[
        "/usr/share/fonts/opentype/noto/NotoSerifCJK-Bold.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
    ]);
    if let (Some(latin), Some(latin_bold), Some(cjk), Some(cjk_bold)) = (latin, latin_bold, cjk, cjk_bold) {
        return Fonts { latin, latin_bold, cjk, cjk_bold };
    }
    eprintln!("指定字体不可用，改用 Arial Unicode 位图级回退");
    let fallback = "/Library/Fonts/Arial Unicode.ttf";
    let one = || load_first(&[fallback]).unwrap_or_else(|| panic!("没有系统字体，无法绘制架构图"));
    Fonts { latin: one(), latin_bold: one(), cjk: one(), cjk_bold: one() }
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch,
        '\u{2E80}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{FF00}'..='\u{FFEF}'
    )
}

fn font_for<'a>(fonts: &'a Fonts, bold: bool, ch: char) -> &'a FontVec {
    if is_cjk(ch) {
        if bold { &fonts.cjk_bold } else { &fonts.cjk }
    } else if bold {
        &fonts.latin_bold
    } else {
        &fonts.latin
    }
}

fn text_metrics(fonts: &Fonts, bold: bool, px: f32, text: &str) -> (f32, f32) {
    let mut width = 0.0f32;
    let mut height = px;
    for ch in text.chars() {
        let font = font_for(fonts, bold, ch);
        let scaled = font.as_scaled(px);
        height = height.max(scaled.height());
        let id = scaled.glyph_id(ch);
        width += if id.0 == 0 { px * 0.5 } else { scaled.h_advance(id) };
    }
    (width, height)
}

fn blend(dst: Rgba<u8>, src: Rgba<u8>, coverage: f32) -> Rgba<u8> {
    let a = (src[3] as f32 / 255.0) * coverage.clamp(0.0, 1.0);
    if a <= 0.0 {
        return dst;
    }
    let inv = 1.0 - a;
    Rgba([
        (src[0] as f32 * a + dst[0] as f32 * inv).round() as u8,
        (src[1] as f32 * a + dst[1] as f32 * inv).round() as u8,
        (src[2] as f32 * a + dst[2] as f32 * inv).round() as u8,
        255,
    ])
}

fn draw_text(img: &mut RgbaImage, fonts: &Fonts, bold: bool, px: f32, x: f32, y: f32, anchor: &str, color: Rgba<u8>, text: &str) {
    let (width, height) = text_metrics(fonts, bold, px, text);
    let (left, top) = match anchor {
        "mt" => (x - width / 2.0, y),
        "mm" => (x - width / 2.0, y - height / 2.0),
        "lm" => (x, y - height / 2.0),
        _ => (x, y),
    };
    let mut caret = left;
    for ch in text.chars() {
        let font = font_for(fonts, bold, ch);
        let scaled = font.as_scaled(px);
        let id = scaled.glyph_id(ch);
        let advance = if id.0 == 0 { px * 0.5 } else { scaled.h_advance(id) };
        if id.0 != 0 {
            let baseline = top + scaled.ascent();
            let glyph = id.with_scale_and_position(px, point(caret, baseline));
            if let Some(outlined) = font.outline_glyph(glyph) {
                let bounds = outlined.px_bounds();
                outlined.draw(|gx, gy, cov| {
                    let px_x = bounds.min.x as i32 + gx as i32;
                    let px_y = bounds.min.y as i32 + gy as i32;
                    if px_x < 0 || px_y < 0 {
                        return;
                    }
                    let (px_x, px_y) = (px_x as u32, px_y as u32);
                    if px_x >= img.width() || px_y >= img.height() {
                        return;
                    }
                    let dest = img.get_pixel(px_x, px_y);
                    img.put_pixel(px_x, px_y, blend(*dest, color, cov));
                });
            }
        }
        caret += advance;
    }
}

fn fill_rect(img: &mut RgbaImage, x0: i32, y0: i32, x1: i32, y1: i32, color: Rgba<u8>) {
    if color[3] < 255 {
        let (x0, x1) = (x0.min(x1), x0.max(x1));
        let (y0, y1) = (y0.min(y1), y0.max(y1));
        for y in y0..y1 {
            for x in x0..x1 {
                if x < 0 || y < 0 {
                    continue;
                }
                let (x, y) = (x as u32, y as u32);
                if x >= img.width() || y >= img.height() {
                    continue;
                }
                let dest = img.get_pixel(x, y);
                img.put_pixel(x, y, blend(*dest, color, 1.0));
            }
        }
        return;
    }
    let x = x0.min(x1).max(0) as u32;
    let y = y0.min(y1).max(0) as u32;
    let w = x0.abs_diff(x1);
    let h = y0.abs_diff(y1);
    if w == 0 || h == 0 {
        return;
    }
    draw_filled_rect_mut(img, Rect::at(x as i32, y as i32).of_size(w, h), color);
}

fn fill_circle(img: &mut RgbaImage, cx: i32, cy: i32, r: i32, color: Rgba<u8>) {
    if r <= 0 {
        return;
    }
    if color[3] < 255 {
        let r2 = r * r;
        for y in cy - r..=cy + r {
            for x in cx - r..=cx + r {
                let dx = x - cx;
                let dy = y - cy;
                if dx * dx + dy * dy > r2 || x < 0 || y < 0 {
                    continue;
                }
                let (x, y) = (x as u32, y as u32);
                if x >= img.width() || y >= img.height() {
                    continue;
                }
                let dest = img.get_pixel(x, y);
                img.put_pixel(x, y, blend(*dest, color, 1.0));
            }
        }
        return;
    }
    draw_filled_circle_mut(img, (cx, cy), r, color);
}

fn fill_round_rect(img: &mut RgbaImage, x0: i32, y0: i32, x1: i32, y1: i32, radius: i32, color: Rgba<u8>) {
    let (x0, x1) = (x0.min(x1), x0.max(x1));
    let (y0, y1) = (y0.min(y1), y0.max(y1));
    let r = radius.max(0).min((x1 - x0) / 2).min((y1 - y0) / 2);
    if r == 0 {
        fill_rect(img, x0, y0, x1, y1, color);
        return;
    }
    fill_rect(img, x0 + r, y0, x1 - r, y1, color);
    fill_rect(img, x0, y0 + r, x1, y1 - r, color);
    fill_circle(img, x0 + r, y0 + r, r, color);
    fill_circle(img, x1 - r, y0 + r, r, color);
    fill_circle(img, x0 + r, y1 - r, r, color);
    fill_circle(img, x1 - r, y1 - r, r, color);
}

fn round_rect(
    img: &mut RgbaImage,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    radius: i32,
    fill: Option<Rgba<u8>>,
    outline: Option<Rgba<u8>>,
    width: i32,
) {
    let radius = radius * SCALE;
    let width = width * SCALE;
    if let Some(color) = outline {
        fill_round_rect(img, x0, y0, x1, y1, radius, color);
    }
    if let Some(color) = fill {
        let inset = if outline.is_some() { width.max(1) } else { 0 };
        fill_round_rect(
            img,
            x0 + inset,
            y0 + inset,
            x1 - inset,
            y1 - inset,
            (radius - inset).max(0),
            color,
        );
    }
}

fn thick_line(img: &mut RgbaImage, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, color: Rgba<u8>) {
    let steps = ((x1 - x0).hypot(y1 - y0) as i32).max(1);
    let r = (width / 2.0).max(0.5) as i32;
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = x0 + (x1 - x0) * t;
        let y = y0 + (y1 - y0) * t;
        draw_filled_circle_mut(img, (x.round() as i32, y.round() as i32), r, color);
    }
    draw_line_segment_mut(img, (x0, y0), (x1, y1), color);
}

fn fill_triangle(img: &mut RgbaImage, ax: i32, ay: i32, bx: i32, by: i32, cx: i32, cy: i32, color: Rgba<u8>) {
    let min_y = ay.min(by).min(cy);
    let max_y = ay.max(by).max(cy);
    let edge = |y: i32, x0: i32, y0: i32, x1: i32, y1: i32| -> Option<f32> {
        if (y < y0 && y < y1) || (y > y0 && y > y1) || y0 == y1 {
            return None;
        }
        let t = (y - y0) as f32 / (y1 - y0) as f32;
        Some(x0 as f32 + (x1 - x0) as f32 * t)
    };
    for y in min_y..=max_y {
        let mut xs = Vec::new();
        if let Some(x) = edge(y, ax, ay, bx, by) {
            xs.push(x);
        }
        if let Some(x) = edge(y, bx, by, cx, cy) {
            xs.push(x);
        }
        if let Some(x) = edge(y, cx, cy, ax, ay) {
            xs.push(x);
        }
        if xs.len() < 2 {
            continue;
        }
        xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        fill_rect(img, xs[0].floor() as i32, y, xs[xs.len() - 1].ceil() as i32, y + 1, color);
    }
}

fn arrow_down(img: &mut RgbaImage, x: i32, y0: i32, y1: i32) {
    let tip = 10 * SCALE;
    thick_line(img, x as f32, y0 as f32, x as f32, (y1 - tip) as f32, (2 * SCALE) as f32, PRIMARY);
    fill_triangle(img, x, y1, x - 6 * SCALE, y1 - tip, x + 6 * SCALE, y1 - tip, PRIMARY);
}

fn arrow_right(img: &mut RgbaImage, x0: i32, x1: i32, y: i32) {
    let tip = 10 * SCALE;
    thick_line(img, x0 as f32, y as f32, (x1 - tip) as f32, y as f32, (2 * SCALE) as f32, PRIMARY);
    fill_triangle(img, x1, y, x1 - tip, y - 6 * SCALE, x1 - tip, y + 6 * SCALE, PRIMARY);
}

fn chip(img: &mut RgbaImage, fonts: &Fonts, x: f32, y: f32, w: f32, h: f32, label: &str, px: f32, fill: Rgba<u8>, ink: Rgba<u8>) {
    fill_round_rect(
        img,
        sf(x) as i32,
        sf(y) as i32,
        sf(x + w) as i32,
        sf(y + h) as i32,
        6 * SCALE,
        fill,
    );
    draw_text(
        img,
        fonts,
        false,
        px * SCALE as f32,
        sf(x + w / 2.0),
        sf(y + h / 2.0),
        "mm",
        ink,
        label,
    );
}

fn main() {
    let fonts = load_fonts();
    let mut img = RgbaImage::from_pixel((W * SCALE) as u32, (H * SCALE) as u32, BG);

    let kicker = 11.0 * SCALE as f32;
    let title = 28.0 * SCALE as f32;
    let sub = 13.0 * SCALE as f32;
    let heading = 15.0 * SCALE as f32;
    let en = 10.0 * SCALE as f32;
    let small = 11.0 * SCALE as f32;
    let num = 10.0 * SCALE as f32;

    draw_text(&mut img, &fonts, true, kicker, sf(W as f32 / 2.0), sf(36.0), "mt", PRIMARY, "STRIKEAGENT-CODER-FLASH");
    draw_text(&mut img, &fonts, true, title, sf(W as f32 / 2.0), sf(68.0), "mt", INK, "架构");
    draw_text(
        &mut img,
        &fonts,
        false,
        sub,
        sf(W as f32 / 2.0),
        sf(108.0),
        "mt",
        MUTED,
        "源代码走到可复现 POC · 审计关卡压误报 · 组合链在完整靶机上抬危害",
    );
    thick_line(&mut img, sf(480.0), sf(128.0), sf(920.0), sf(128.0), SCALE as f32, HAIR);

    round_rect(&mut img, s(40), s(148), s(1360), s(268), 10, Some(CARD), Some(HAIR), 1);
    draw_text(&mut img, &fonts, true, heading, sf(60.0), sf(164.0), "lt", INK, "01  控制台");
    draw_text(&mut img, &fonts, false, en, sf(200.0), sf(168.0), "lt", MUTED, "Vite  React  :5302");
    for (x, w, label) in [
        (60.0, 200.0, "数据大屏"),
        (272.0, 200.0, "审计列表"),
        (484.0, 220.0, "项目详情 · 流水线"),
        (716.0, 180.0, "漏洞库"),
        (908.0, 190.0, "监控模式"),
        (1110.0, 190.0, "设置"),
    ] {
        chip(&mut img, &fonts, x, 200.0, w, 44.0, label, 11.0, PRIMARY_DIM, INK);
    }
    arrow_down(&mut img, s(700), s(268), s(292));

    round_rect(&mut img, s(40), s(292), s(1360), s(412), 10, Some(CARD), Some(HAIR), 1);
    draw_text(&mut img, &fonts, true, heading, sf(60.0), sf(308.0), "lt", INK, "02  API 与编排");
    draw_text(&mut img, &fonts, false, en, sf(230.0), sf(312.0), "lt", MUTED, "Express  WebSocket  SQLite  :8787");
    for (x, w, label) in [
        (60, 250, "REST  项目 / 漏洞 / 报告 / 设置"),
        (330, 250, "WS  审计与验证事件推到详情页"),
        (600, 250, "任务队列  审计槽与验证槽分计"),
        (870, 220, "继续  从最远已完成环节接着跑"),
        (1110, 190, "孤儿任务标暂停并广播"),
    ] {
        round_rect(&mut img, s(x), s(348), s(x + w), s(388), 6, Some(WASH), Some(HAIR), 1);
        draw_text(&mut img, &fonts, false, small, sf(x as f32 + 12.0), sf(368.0), "lm", INK, label);
    }
    arrow_down(&mut img, s(700), s(412), s(440));

    round_rect(&mut img, s(40), s(440), s(680), s(900), 10, Some(CARD), Some(HAIR), 1);
    draw_text(&mut img, &fonts, true, heading, sf(60.0), sf(456.0), "lt", INK, "03  审计流水线");
    draw_text(&mut img, &fonts, false, en, sf(60.0), sf(484.0), "lt", MUTED, "AUDIT   subagent → dedup → codeverify → regrade");
    let audit_steps = [
        ("A1", "多智能体审计", "1 路主控只分配方向；按语言并发 4 路专项 Pi，只产出独立漏洞"),
        ("A2", "AI 智能去重", "按文件装箱合并同根发现；同点多面可保留，供后续逐面验证"),
        ("A3", "代码级验证", "沿源码确认可达性与真伪，假阳性在进靶机前裁掉"),
        ("A4", "红队二次评级", "去重 / 验证 / 评级共用工人池：每路 10 条、最多 10 路，超出排队"),
    ];
    let mut yy = 516;
    for (n, title_text, body) in audit_steps {
        round_rect(&mut img, s(60), s(yy), s(660), s(yy + 82), 8, Some(WASH), Some(HAIR), 1);
        draw_text(&mut img, &fonts, true, num, sf(80.0), sf(yy as f32 + 18.0), "lt", PRIMARY, n);
        draw_text(&mut img, &fonts, true, heading, sf(118.0), sf(yy as f32 + 16.0), "lt", INK, title_text);
        draw_text(&mut img, &fonts, false, small, sf(118.0), sf(yy as f32 + 48.0), "lt", MUTED, body);
        yy += 92;
    }

    round_rect(&mut img, s(720), s(440), s(1360), s(900), 10, Some(CARD), Some(PRIMARY), 2);
    fill_rect(&mut img, s(720), s(896), s(1360), s(900), PRIMARY);
    draw_text(&mut img, &fonts, true, heading, sf(740.0), sf(456.0), "lt", PRIMARY, "04  验证流水线");
    draw_text(&mut img, &fonts, false, en, sf(740.0), sf(484.0), "lt", PRIMARY, "VERIFY   env → remote → chain");
    let verify_steps = [
        ("V1", "靶机环境", "Compose 拉起完整 HTTP 整站；可与审计并行预搭建，不走最小运行时"),
        ("V2", "远程单洞", "在靶机上逐条打严重 / 高危 / 中危；Pi docker exec 实测，禁止只读源码判成功"),
        ("V3", "组合验证", "复用已确认单洞，构造无权限 / 低权限 → RCE 链；不做管理员起步"),
    ];
    yy = 516;
    for (n, title_text, body) in verify_steps {
        round_rect(&mut img, s(740), s(yy), s(1340), s(yy + 108), 8, Some(WASH), Some(HAIR), 1);
        draw_text(&mut img, &fonts, true, num, sf(760.0), sf(yy as f32 + 22.0), "lt", PRIMARY, n);
        draw_text(&mut img, &fonts, true, heading, sf(798.0), sf(yy as f32 + 20.0), "lt", INK, title_text);
        if let Some((a, b)) = body.split_once('；') {
            draw_text(&mut img, &fonts, false, small, sf(798.0), sf(yy as f32 + 52.0), "lt", MUTED, &format!("{a}；"));
            draw_text(&mut img, &fonts, false, small, sf(798.0), sf(yy as f32 + 76.0), "lt", MUTED, b);
        } else {
            draw_text(&mut img, &fonts, false, small, sf(798.0), sf(yy as f32 + 56.0), "lt", MUTED, body);
        }
        yy += 120;
    }
    arrow_down(&mut img, s(700), s(900), s(928));

    round_rect(&mut img, s(40), s(928), s(1360), s(1148), 10, Some(CARD), Some(HAIR), 1);
    draw_text(&mut img, &fonts, true, heading, sf(60.0), sf(944.0), "lt", INK, "05  多智能体调度");
    draw_text(
        &mut img,
        &fonts,
        false,
        small,
        sf(250.0),
        sf(948.0),
        "lt",
        MUTED,
        "每语言 4 路专项 + 1 路主控；后端真正拉 Pi，不是提示词假装并发",
    );
    let langs = ["Java", "Go", "Python", "PHP", "JS/TS", "Rust", "Ruby", "C#", "C", "C++", "Solidity"];
    let lang_left = 60.0f32;
    let lang_right = 1340.0f32;
    let lang_gap = 14.0f32;
    let lang_w = (lang_right - lang_left - lang_gap * (langs.len() as f32 - 1.0)) / langs.len() as f32;
    for (i, label) in langs.iter().enumerate() {
        chip(
            &mut img,
            &fonts,
            lang_left + i as f32 * (lang_w + lang_gap),
            980.0,
            lang_w,
            36.0,
            label,
            11.0,
            PRIMARY_DIM,
            INK,
        );
    }
    let notes = [
        (60.0, 420.0, "专项方向", "RCE · 注入 · 文件 · 鉴权为主", "CWE 面合并进 4 路，无收口桶"),
        (500.0, 400.0, "落盘契约", "每路写入 JSON/<type>.json", "漏跑由编排核对并补派"),
        (920.0, 380.0, "主控调度", "只分配方向、等 JSON 汇总", "自己不挖洞；漏跑则补派"),
    ];
    for (x, w, title_text, line_a, line_b) in notes {
        round_rect(&mut img, sf(x) as i32, s(1032), sf(x + w) as i32, s(1124), 8, Some(WASH), Some(HAIR), 1);
        draw_text(&mut img, &fonts, true, heading, sf(x + 16.0), sf(1048.0), "lt", INK, title_text);
        draw_text(&mut img, &fonts, false, small, sf(x + 16.0), sf(1078.0), "lt", MUTED, line_a);
        draw_text(&mut img, &fonts, false, small, sf(x + 16.0), sf(1100.0), "lt", MUTED, line_b);
    }
    arrow_down(&mut img, s(700), s(1148), s(1176));

    round_rect(&mut img, s(40), s(1176), s(1360), s(1440), 10, Some(CARD), Some(HAIR), 1);
    draw_text(&mut img, &fonts, true, heading, sf(60.0), sf(1192.0), "lt", INK, "06  执行与落盘");
    draw_text(
        &mut img,
        &fonts,
        false,
        small,
        sf(220.0),
        sf(1196.0),
        "lt",
        MUTED,
        "控制台是 Node；Docker 只给远程验证拉靶机",
    );
    let blocks = [
        (60.0, 300.0, "Pi CLI", ["本机 pi，默认 deepseek-flash", "--mode json · 无会话", "审计 / 验证 / 组合分通道", "密钥不进仓库"]),
        (380.0, 300.0, "Compose 靶机", ["完整 HTTP 整站，不走 mini", "按当前工作区源码搭建", "healthy 后才允许远程实测", "失败不阻断审计侧关卡"]),
        (700.0, 300.0, "工作区  SQLite", ["backend/workspace/<id>", "发现、去重、评级 JSON", "事件流与状态机", "上传与克隆源码只读"]),
        (1020.0, 280.0, "交付", ["控制台漏洞与验证 Tab", "HTML 安全审计报告", "等级分布与类别条形图", "组合链结论写回项目"]),
    ];
    for (x, w, title_text, lines) in blocks {
        round_rect(&mut img, sf(x) as i32, s(1232), sf(x + w) as i32, s(1416), 8, Some(WASH), Some(HAIR), 1);
        draw_text(&mut img, &fonts, true, heading, sf(x + 16.0), sf(1250.0), "lt", INK, title_text);
        for (i, line) in lines.iter().enumerate() {
            draw_text(&mut img, &fonts, false, small, sf(x + 16.0), sf(1288.0 + i as f32 * 28.0), "lt", MUTED, line);
        }
    }

    // 右箭头在原脚本里有函数但主流程没用到，保留以免以后补图时缺形状。
    let _ = arrow_right;

    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/assets/architecture.png");
    save_png(&img, &out);
    println!("wrote {} {}x{}", out.display(), img.width(), img.height());
}

fn save_png(img: &RgbaImage, path: &Path) {
    let mut rgb = image::RgbImage::new(img.width(), img.height());
    for (x, y, pixel) in img.enumerate_pixels() {
        let a = pixel[3] as f32 / 255.0;
        let mix = |c: u8, bg: u8| (c as f32 * a + bg as f32 * (1.0 - a)).round() as u8;
        rgb.put_pixel(x, y, image::Rgb([mix(pixel[0], BG[0]), mix(pixel[1], BG[1]), mix(pixel[2], BG[2])]));
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    rgb.save(path).unwrap_or_else(|err| panic!("写出 {} 失败：{err}", path.display()));
}
