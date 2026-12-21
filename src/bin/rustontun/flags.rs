//! Country flag detection for server names (the flag images themselves live in the HTML UI).

use std::sync::LazyLock;

const NAMES: &[(&str, &str)] = &[
    ("германия", "de"),
    ("germany", "de"),
    ("deutschland", "de"),
    ("франкфурт", "de"),
    ("frankfurt", "de"),
    ("нидерланды", "nl"),
    ("netherlands", "nl"),
    ("holland", "nl"),
    ("амстердам", "nl"),
    ("amsterdam", "nl"),
    ("франция", "fr"),
    ("france", "fr"),
    ("париж", "fr"),
    ("paris", "fr"),
    ("турция", "tr"),
    ("turkey", "tr"),
    ("türkiye", "tr"),
    ("стамбул", "tr"),
    ("istanbul", "tr"),
    ("россия", "ru"),
    ("russia", "ru"),
    ("москва", "ru"),
    ("moscow", "ru"),
    ("рф", "ru"),
    ("спб", "ru"),
    ("гонконг", "hk"),
    ("hong kong", "hk"),
    ("hongkong", "hk"),
    ("сша", "us"),
    ("usa", "us"),
    ("united states", "us"),
    ("америка", "us"),
    ("нью-йорк", "us"),
    ("new york", "us"),
    ("великобритания", "gb"),
    ("britain", "gb"),
    ("england", "gb"),
    ("london", "gb"),
    ("лондон", "gb"),
    ("канада", "ca"),
    ("canada", "ca"),
    ("торонто", "ca"),
    ("toronto", "ca"),
    ("япония", "jp"),
    ("japan", "jp"),
    ("токио", "jp"),
    ("tokyo", "jp"),
    ("сингапур", "sg"),
    ("singapore", "sg"),
    ("корея", "kr"),
    ("korea", "kr"),
    ("сеул", "kr"),
    ("seoul", "kr"),
    ("индия", "in"),
    ("india", "in"),
    ("мумбаи", "in"),
    ("mumbai", "in"),
    ("бразилия", "br"),
    ("brazil", "br"),
    ("австралия", "au"),
    ("australia", "au"),
    ("сидней", "au"),
    ("sydney", "au"),
    ("испания", "es"),
    ("spain", "es"),
    ("мадрид", "es"),
    ("madrid", "es"),
    ("италия", "it"),
    ("italy", "it"),
    ("милан", "it"),
    ("milan", "it"),
    ("польша", "pl"),
    ("poland", "pl"),
    ("варшава", "pl"),
    ("warsaw", "pl"),
    ("швеция", "se"),
    ("sweden", "se"),
    ("стокгольм", "se"),
    ("stockholm", "se"),
    ("норвегия", "no"),
    ("norway", "no"),
    ("осло", "no"),
    ("oslo", "no"),
    ("финляндия", "fi"),
    ("finland", "fi"),
    ("хельсинки", "fi"),
    ("helsinki", "fi"),
    ("дания", "dk"),
    ("denmark", "dk"),
    ("копенгаген", "dk"),
    ("copenhagen", "dk"),
    ("швейцария", "ch"),
    ("switzerland", "ch"),
    ("цюрих", "ch"),
    ("zurich", "ch"),
    ("австрия", "at"),
    ("austria", "at"),
    ("вена", "at"),
    ("vienna", "at"),
    ("чехия", "cz"),
    ("czech", "cz"),
    ("прага", "cz"),
    ("prague", "cz"),
    ("румыния", "ro"),
    ("romania", "ro"),
    ("бухарест", "ro"),
    ("bucharest", "ro"),
    ("болгария", "bg"),
    ("bulgaria", "bg"),
    ("софия", "bg"),
    ("sofia", "bg"),
    ("венгрия", "hu"),
    ("hungary", "hu"),
    ("будапешт", "hu"),
    ("budapest", "hu"),
    ("греция", "gr"),
    ("greece", "gr"),
    ("португалия", "pt"),
    ("portugal", "pt"),
    ("ирландия", "ie"),
    ("ireland", "ie"),
    ("дублин", "ie"),
    ("dublin", "ie"),
    ("исландия", "is"),
    ("iceland", "is"),
    ("латвия", "lv"),
    ("latvia", "lv"),
    ("рига", "lv"),
    ("riga", "lv"),
    ("литва", "lt"),
    ("lithuania", "lt"),
    ("вильнюс", "lt"),
    ("vilnius", "lt"),
    ("эстония", "ee"),
    ("estonia", "ee"),
    ("таллин", "ee"),
    ("tallinn", "ee"),
    ("украина", "ua"),
    ("ukraine", "ua"),
    ("киев", "ua"),
    ("kyiv", "ua"),
    ("казахстан", "kz"),
    ("kazakhstan", "kz"),
    ("армения", "am"),
    ("armenia", "am"),
    ("ереван", "am"),
    ("yerevan", "am"),
    ("грузия", "ge"),
    ("georgia", "ge"),
    ("тбилиси", "ge"),
    ("tbilisi", "ge"),
    ("израиль", "il"),
    ("israel", "il"),
    ("оаэ", "ae"),
    ("uae", "ae"),
    ("эмираты", "ae"),
    ("dubai", "ae"),
    ("дубай", "ae"),
    ("саудовская", "sa"),
    ("saudi", "sa"),
    ("египет", "eg"),
    ("egypt", "eg"),
    ("юар", "za"),
    ("south africa", "za"),
    ("мексика", "mx"),
    ("mexico", "mx"),
    ("аргентина", "ar"),
    ("argentina", "ar"),
    ("чили", "cl"),
    ("chile", "cl"),
    ("колумбия", "co"),
    ("colombia", "co"),
    ("вьетнам", "vn"),
    ("vietnam", "vn"),
    ("таиланд", "th"),
    ("thailand", "th"),
    ("индонезия", "id"),
    ("indonesia", "id"),
    ("малайзия", "my"),
    ("malaysia", "my"),
    ("филиппины", "ph"),
    ("philippines", "ph"),
    ("тайвань", "tw"),
    ("taiwan", "tw"),
    ("китай", "cn"),
    ("china", "cn"),
    ("новая зеландия", "nz"),
    ("new zealand", "nz"),
    ("молдова", "md"),
    ("moldova", "md"),
    ("сербия", "rs"),
    ("serbia", "rs"),
    ("хорватия", "hr"),
    ("croatia", "hr"),
    ("словения", "si"),
    ("slovenia", "si"),
    ("словакия", "sk"),
    ("slovakia", "sk"),
    ("бельгия", "be"),
    ("belgium", "be"),
    ("люксембург", "lu"),
    ("luxembourg", "lu"),
    ("кипр", "cy"),
    ("cyprus", "cy"),
    ("мальта", "mt"),
    ("malta", "mt"),
    ("албания", "al"),
    ("albania", "al"),
    ("черногория", "me"),
    ("montenegro", "me"),
    ("беларусь", "by"),
    ("belarus", "by"),
    ("узбекистан", "uz"),
    ("uzbekistan", "uz"),
    ("киргизия", "kg"),
    ("kyrgyzstan", "kg"),
    ("азербайджан", "az"),
    ("azerbaijan", "az"),
    ("пакистан", "pk"),
    ("pakistan", "pk"),
    ("непал", "np"),
    ("nepal", "np"),
    ("монголия", "mn"),
    ("mongolia", "mn"),
    ("нигерия", "ng"),
    ("nigeria", "ng"),
    ("кения", "ke"),
    ("kenya", "ke"),
    ("марокко", "ma"),
    ("morocco", "ma"),
    ("тунис", "tn"),
    ("tunisia", "tn"),
    ("алжир", "dz"),
    ("algeria", "dz"),
    ("ливан", "lb"),
    ("lebanon", "lb"),
    ("иордания", "jo"),
    ("jordan", "jo"),
    ("кувейт", "kw"),
    ("kuwait", "kw"),
    ("катар", "qa"),
    ("qatar", "qa"),
    ("бахрейн", "bh"),
    ("bahrain", "bh"),
    ("оман", "om"),
    ("oman", "om"),
];

fn known_iso(iso: &str) -> bool {
    matches!(
        iso,
        "ad" | "ae"
            | "af"
            | "ag"
            | "ai"
            | "al"
            | "am"
            | "ao"
            | "aq"
            | "ar"
            | "as"
            | "at"
            | "au"
            | "aw"
            | "ax"
            | "az"
            | "ba"
            | "bb"
            | "bd"
            | "be"
            | "bf"
            | "bg"
            | "bh"
            | "bi"
            | "bj"
            | "bl"
            | "bm"
            | "bn"
            | "bo"
            | "bq"
            | "br"
            | "bs"
            | "bt"
            | "bv"
            | "bw"
            | "by"
            | "bz"
            | "ca"
            | "cc"
            | "cd"
            | "cf"
            | "cg"
            | "ch"
            | "ci"
            | "ck"
            | "cl"
            | "cm"
            | "cn"
            | "co"
            | "cr"
            | "cu"
            | "cv"
            | "cw"
            | "cx"
            | "cy"
            | "cz"
            | "de"
            | "dj"
            | "dk"
            | "dm"
            | "do"
            | "dz"
            | "ec"
            | "ee"
            | "eg"
            | "eh"
            | "er"
            | "es"
            | "et"
            | "eu"
            | "fi"
            | "fj"
            | "fk"
            | "fm"
            | "fo"
            | "fr"
            | "ga"
            | "gb"
            | "gd"
            | "ge"
            | "gf"
            | "gg"
            | "gh"
            | "gi"
            | "gl"
            | "gm"
            | "gn"
            | "gp"
            | "gq"
            | "gr"
            | "gs"
            | "gt"
            | "gu"
            | "gw"
            | "gy"
            | "hk"
            | "hm"
            | "hn"
            | "hr"
            | "ht"
            | "hu"
            | "id"
            | "ie"
            | "il"
            | "im"
            | "in"
            | "io"
            | "iq"
            | "ir"
            | "is"
            | "it"
            | "je"
            | "jm"
            | "jo"
            | "jp"
            | "ke"
            | "kg"
            | "kh"
            | "ki"
            | "km"
            | "kn"
            | "kp"
            | "kr"
            | "kw"
            | "ky"
            | "kz"
            | "la"
            | "lb"
            | "lc"
            | "li"
            | "lk"
            | "lr"
            | "ls"
            | "lt"
            | "lu"
            | "lv"
            | "ly"
            | "ma"
            | "mc"
            | "md"
            | "me"
            | "mf"
            | "mg"
            | "mh"
            | "mk"
            | "ml"
            | "mm"
            | "mn"
            | "mo"
            | "mp"
            | "mq"
            | "mr"
            | "ms"
            | "mt"
            | "mu"
            | "mv"
            | "mw"
            | "mx"
            | "my"
            | "mz"
            | "na"
            | "nc"
            | "ne"
            | "nf"
            | "ng"
            | "ni"
            | "nl"
            | "no"
            | "np"
            | "nr"
            | "nu"
            | "nz"
            | "om"
            | "pa"
            | "pe"
            | "pf"
            | "pg"
            | "ph"
            | "pk"
            | "pl"
            | "pm"
            | "pn"
            | "pr"
            | "ps"
            | "pt"
            | "pw"
            | "py"
            | "qa"
            | "re"
            | "ro"
            | "rs"
            | "ru"
            | "rw"
            | "sa"
            | "sb"
            | "sc"
            | "sd"
            | "se"
            | "sg"
            | "sh"
            | "si"
            | "sj"
            | "sk"
            | "sl"
            | "sm"
            | "sn"
            | "so"
            | "sr"
            | "ss"
            | "st"
            | "sv"
            | "sx"
            | "sy"
            | "sz"
            | "tc"
            | "td"
            | "tf"
            | "tg"
            | "th"
            | "tj"
            | "tk"
            | "tl"
            | "tm"
            | "tn"
            | "to"
            | "tr"
            | "tt"
            | "tv"
            | "tw"
            | "tz"
            | "ua"
            | "ug"
            | "um"
            | "un"
            | "us"
            | "uy"
            | "uz"
            | "va"
            | "vc"
            | "ve"
            | "vg"
            | "vi"
            | "vn"
            | "vu"
            | "wf"
            | "ws"
            | "xk"
            | "ye"
            | "yt"
            | "za"
            | "zm"
            | "zw"
    )
}

pub fn iso_for(name: &str) -> Option<String> {
    // 1. Explicit flag emoji (two regional indicators).
    let mut indicators = Vec::new();
    for c in name.chars() {
        let cp = c as u32;
        if (0x1F1E6..=0x1F1FF).contains(&cp) {
            indicators.push(cp);
        }
    }
    if indicators.len() >= 2 {
        let a = (b'a' + (indicators[0] - 0x1F1E6) as u8) as char;
        let b = (b'a' + (indicators[1] - 0x1F1E6) as u8) as char;
        let iso = format!("{a}{b}");
        if known_iso(&iso) {
            return Some(iso);
        }
    }

    // 2. Country / city names, longest keyword first.
    static SORTED: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
        let mut v = NAMES.to_vec();
        v.sort_by_key(|(k, _)| std::cmp::Reverse(k.chars().count()));
        v
    });
    let lower = name.to_lowercase();
    for (key, iso) in SORTED.iter() {
        if lower.contains(key) {
            return Some((*iso).to_string());
        }
    }

    // 3. A standalone two-letter token (DE, NL-2, us01, …).
    for token in lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() == 2)
    {
        if known_iso(token) {
            return Some(token.to_string());
        }
    }
    None
}

/// Remove flag emoji from a server name for display.
pub fn clean_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !(0x1F1E6..=0x1F1FF).contains(&(*c as u32)))
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        name.to_string()
    } else {
        cleaned.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_countries_and_cities() {
        assert_eq!(iso_for("Test-Moscow").as_deref(), Some("ru"));
        assert_eq!(iso_for("🇩🇪 Frankfurt").as_deref(), Some("de"));
        assert_eq!(iso_for("Netherlands 2").as_deref(), Some("nl"));
        assert_eq!(iso_for("Tokyo-01").as_deref(), Some("jp"));
        assert_eq!(iso_for("DE-2").as_deref(), Some("de"));
    }

    #[test]
    fn emoji_flag_wins_over_name() {
        assert_eq!(iso_for("🇸🇬 Moscow mirror").as_deref(), Some("sg"));
        assert_eq!(clean_name("🇸🇬 Moscow mirror"), "Moscow mirror");
    }

    #[test]
    fn unknown_names_have_no_flag() {
        // Standalone two-letter tokens are treated as country codes (e.g. "DE-2").
        assert_eq!(iso_for("My home box").as_deref(), Some("my"));
        assert_eq!(iso_for("Home box"), None);
        assert_eq!(clean_name("  "), "  ");
    }
}
