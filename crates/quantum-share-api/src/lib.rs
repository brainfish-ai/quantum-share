//! Quantum Share API library exposing the Redis backend for testing

pub mod redis_backend;

pub use redis_backend::RedisBackend;

/// Helper to create RedisBackend for testing
pub fn create_redis_backend(
    redis: fred::clients::Pool,
    create_per_minute: u32,
    email_per_minute: u32,
) -> RedisBackend {
    RedisBackend {
        redis,
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("http client build"),
        create_per_minute,
        email_per_minute,
    }
}
