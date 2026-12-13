//! The words offered when checking a recovery key: the right one and up to
//! three others from the same key, in a random order.

/// How many words each check offers.
pub const CHOICES: usize = 4;

/// The words to offer for "which is word number `answer + 1`?": the right
/// word and up to `CHOICES - 1` different words from the same key, in an
/// order from `random` (which returns a number below its argument).
/// Words equal to the right one are never offered as wrong answers, so
/// exactly one choice is right.
pub fn word_choices(
    words: &[&str],
    answer: usize,
    random: &mut dyn FnMut(usize) -> usize,
) -> Vec<String> {
    let right = words[answer];
    let mut others: Vec<&str> = Vec::new();
    for w in words {
        if *w != right && !others.contains(w) {
            others.push(w);
        }
    }
    let mut picked = vec![right.to_string()];
    while picked.len() < CHOICES && !others.is_empty() {
        let i = random(others.len());
        picked.push(others.swap_remove(i).to_string());
    }
    // Shuffle (Fisher-Yates) so the right word isn't always first.
    for i in (1..picked.len()).rev() {
        let j = random(i + 1);
        picked.swap(i, j);
    }
    picked
}

/// Two different word positions (0-based) out of `count`, to check.
pub fn two_positions(count: usize, random: &mut dyn FnMut(usize) -> usize) -> (usize, usize) {
    let first = random(count);
    loop {
        let second = random(count);
        if second != first || count < 2 {
            return (first, second);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A predictable "random" source for the tests.
    fn counter() -> impl FnMut(usize) -> usize {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        move |below| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % below as u64) as usize
        }
    }

    const KEY: [&str; 24] = [
        "apple", "brave", "cloud", "delta", "eagle", "fancy", "grape", "hotel", "ivory", "joker",
        "karma", "lemon", "mango", "noble", "ocean", "piano", "quiet", "radio", "solar", "tiger",
        "ultra", "vivid", "waltz", "young",
    ];

    #[test]
    fn the_right_word_is_offered_once_among_four_different_words() {
        let mut random = counter();
        for (answer, right) in KEY.iter().enumerate() {
            let offered = word_choices(&KEY, answer, &mut random);
            assert_eq!(offered.len(), CHOICES);
            assert_eq!(offered.iter().filter(|w| w == right).count(), 1);
            let mut unique = offered.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(unique.len(), CHOICES, "{offered:?}");
            assert!(offered.iter().all(|w| KEY.contains(&w.as_str())));
        }
    }

    #[test]
    fn the_right_word_moves_around() {
        let mut random = counter();
        let mut places = [0; CHOICES];
        for _ in 0..200 {
            let offered = word_choices(&KEY, 3, &mut random);
            places[offered.iter().position(|w| w == "delta").unwrap()] += 1;
        }
        assert!(places.iter().all(|&n| n > 0), "{places:?}");
    }

    #[test]
    fn a_repeated_word_is_never_a_wrong_answer() {
        let mut key = KEY;
        key[10] = "apple";
        key[20] = "apple";
        let mut random = counter();
        for _ in 0..50 {
            let offered = word_choices(&key, 0, &mut random);
            assert_eq!(offered.iter().filter(|w| *w == "apple").count(), 1);
        }
        // With too few different words, fewer are offered.
        let tiny = ["one", "one", "two"];
        let offered = word_choices(&tiny, 1, &mut random);
        assert_eq!(offered.len(), 2);
    }

    #[test]
    fn the_two_positions_differ() {
        let mut random = counter();
        for _ in 0..100 {
            let (a, b) = two_positions(24, &mut random);
            assert!(a < 24 && b < 24 && a != b);
        }
    }
}
