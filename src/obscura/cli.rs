//! Command line handlers used when the provider is Obscura.

use anyhow::bail;

use crate::cli::RelayCommand;
use crate::config::Config;

pub async fn relay(command: RelayCommand, config: &Config) -> anyhow::Result<()> {
    match command {
        RelayCommand::List { country } => match super::load_exit_cache(config)? {
            Some(list) => super::print_exits(&list, country.as_deref()),
            None => println!("No cached Obscura exit list. Run 'relay update'."),
        },
        RelayCommand::Update => {
            println!("Fetching Obscura exits...");
            let list = super::update_exit_cache(config).await?;
            println!("Updated: {} exits", list.exits.len());
        }
    }
    Ok(())
}

pub async fn login(number: String, mut config: Config) -> anyhow::Result<()> {
    let number = super::normalize_account_id(&number);
    if number.is_empty() {
        bail!("Account number is empty.");
    }
    config.account.obscura_account_id = Some(number.clone());
    config.save()?;
    match super::describe_account(&number).await {
        Ok(summary) => println!("{summary}"),
        Err(error) => println!("Warning: Could not verify account: {error}"),
    }
    println!("Obscura account saved.");
    Ok(())
}

pub async fn account_status(config: &Config) -> anyhow::Result<()> {
    println!("Provider: obscura");
    let Ok(id) = super::account_id(config) else {
        println!("Not logged in.");
        return Ok(());
    };
    println!("Account: {}...", id.chars().take(3).collect::<String>());
    match super::describe_account(&id).await {
        Ok(summary) => println!("{summary}"),
        Err(error) => println!("Could not fetch account info: {error}"),
    }
    Ok(())
}

pub fn logout(mut config: Config) -> anyhow::Result<()> {
    config.account.obscura_account_id = None;
    config.save()?;
    super::delete_key(&config)?;
    println!("Logged out. Obscura key removed.");
    Ok(())
}
