use pgorm::Transact;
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
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>()?);
    let strategy = Argon2idStrategy::new(pepper.into_bytes(), 19, 2, 1)?;
    let users = trapezia::user::PgUsers::<AsciiUsername>::new(pool.clone(), "users");
    let passwords = PgPasswords::new(pool.clone(), "user_passwords", strategy);

    let username = std::env::args().nth(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: makeuser <username>",
        )
    })?;
    let new_user = NewUser::new(&username)?;

    let mut conn = pool.get().await?;
    let user = conn
        .transaction(
            async |tx| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                let user = users.create_user_transaction(tx, new_user).await?;
                passwords
                    .set_password_transaction(tx, user.id, &password)
                    .await?;
                Ok(user)
            },
        )
        .await
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    println!("{:#?}", user);

    Ok(())
}
