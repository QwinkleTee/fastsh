//! Integration tests for the scheduler and retry policy.

use stream_engine::engine::RetryPolicy;
use stream_engine::parser::{parse, Token};
use stream_engine::{constrained_engine, default_engine, ByteSize};

#[test]
fn parses_mixed_stream() {
    let stream = parse("hello 42 world!\n").expect("valid stream");
    let tokens: Vec<Token> = stream.tokens().cloned().collect();
    assert_eq!(
        tokens,
        vec![
            Token::Word("hello".into()),
            Token::Number(42),
            Token::Word("world".into()),
            Token::Punct('!'),
            Token::Newline,
        ]
    );
}

#[test]
fn rejects_unterminated_number() {
    let err = parse("999999999999999999999999").unwrap_err();
    assert_eq!(err, 0);
}

#[test]
fn fixed_policy_never_backs_off() {
    let policy = RetryPolicy::fixed(4, 50);
    assert_eq!(policy.delay_for(1), 0);
    assert_eq!(policy.delay_for(2), 50);
    assert_eq!(policy.delay_for(4), 50);
}

#[test]
fn exponential_policy_doubles() {
    let policy = RetryPolicy::exponential(5, 10);
    assert_eq!(policy.delay_for(2), 10);
    assert_eq!(policy.delay_for(3), 20);
    assert_eq!(policy.delay_for(4), 40);
}

#[test]
fn engine_drains_submitted_streams() {
    let mut engine = default_engine();
    for line in ["alpha 1\n", "beta 22\n", "gamma 333\n"] {
        engine.submit(parse(line).unwrap());
    }
    let bytes = engine.drain();
    assert!(bytes > 0);
    assert_eq!(engine.stats().processed.load(std::sync::atomic::Ordering::Relaxed), 3);
}

#[test]
fn constrained_engine_drops_oldest_when_full() {
    let mut engine = constrained_engine(ByteSize::kib(16));
    for i in 0..40 {
        engine.submit(parse(&format!("item{i}\n")).unwrap());
    }
    assert!(engine.stats().dropped.load(std::sync::atomic::Ordering::Relaxed) > 0);
}
