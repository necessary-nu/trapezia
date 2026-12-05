use sqlx::PgPool;
use trapezia::{
    password::{PasswordStoreTransactional, PgPasswords},
    strategy::password::Argon2idStrategy,
    user::{NewUser, UserStoreTransactional},
    username::ascii::AsciiUsername,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url = std::env::var("DATABASE_URL")?;
    let pepper = std::env::var("TRAPEZIA_PASSWORD_PEPPER")?;
    let password = std::env::var("TRAPEZIA_NEW_USER_PASSWORD")?;
    let pool = PgPool::connect(&database_url).await?;
    let strategy = Argon2idStrategy::new(pepper.into_bytes(), 19, 2, 1)?;
    let users = trapezia::user::PgUsers::<AsciiUsername>::new(pool.clone(), "users");
    let passwords = PgPasswords::new(pool.clone(), "user_passwords", strategy);

    let username = std::env::args().nth(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: makeuser <username>",
        )
    })?;

    let mut transaction = pool.begin().await?;
    let user = users
        .create_user_transaction(&mut transaction, NewUser::new(&username)?)
        .await?;
    passwords
        .set_password_transaction(&mut transaction, user.id, &password)
        .await?;
    transaction.commit().await?;
    println!("{:#?}", user);

    Ok(())
}
