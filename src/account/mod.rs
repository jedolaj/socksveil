use anyhow::{Context, Result};
use ipnetwork::{Ipv4Network, Ipv6Network};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::config::Config;
use mullvad_api::proxy::ApiConnectionMode;
use mullvad_api::{AccountsProxy, DevicesProxy};
use talpid_types::net::wireguard::PrivateKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceData {
    pub device_id: String,
    pub device_name: String,
    pub private_key: PrivateKey,
    pub ipv4_address: Ipv4Network,
    pub ipv6_address: Ipv6Network,
}

impl DeviceData {
    fn path() -> PathBuf {
        Config::config_dir().join("device.json")
    }

    pub fn load() -> Result<Option<Self>> {
        let path = Self::path();
        if !path.exists() {
            return Ok(None);
        }
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read device data from {}", path.display()))?;
        let data: Self =
            serde_json::from_str(&content).with_context(|| "Failed to parse device data")?;
        Ok(Some(data))
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path();
        let parent = path
            .parent()
            .context("device data path has no parent directory")?;
        std::fs::create_dir_all(parent)?;
        let contents = serde_json::to_vec_pretty(self)?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(&contents)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, contents)?;
        }
        Ok(())
    }

    pub fn delete() -> Result<()> {
        let path = Self::path();
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    fn from_registration(
        device: mullvad_types::device::Device,
        addresses: mullvad_types::wireguard::AssociatedAddresses,
        private_key: PrivateKey,
    ) -> Self {
        Self {
            device_id: device.id,
            device_name: device.name,
            private_key,
            ipv4_address: addresses.ipv4_address,
            ipv6_address: addresses.ipv6_address,
        }
    }
}

fn accounts_proxy(handle: &mullvad_api::rest::MullvadRestHandle) -> AccountsProxy {
    AccountsProxy::new(handle.clone())
}

fn devices_proxy(handle: &mullvad_api::rest::MullvadRestHandle) -> DevicesProxy {
    DevicesProxy::new(handle.clone())
}

pub async fn create_api_handle() -> Result<mullvad_api::rest::MullvadRestHandle> {
    let endpoint = mullvad_api::ApiEndpoint::from_env_vars();
    let cache_dir = Config::cache_dir();
    std::fs::create_dir_all(&cache_dir)
        .with_context(|| format!("Failed to create cache dir {}", cache_dir.display()))?;

    let runtime = mullvad_api::Runtime::with_cache(&endpoint, &cache_dir, true)
        .await
        .context("Failed to create API runtime")?;

    let handle = runtime.mullvad_rest_handle(ApiConnectionMode::Direct.into_provider());
    Ok(handle)
}

pub async fn check_account(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<mullvad_types::account::AccountData> {
    accounts_proxy(handle)
        .get_data(account_number.to_string())
        .await
        .context("Failed to get account data")
}

pub async fn register_device(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<DeviceData> {
    let private_key = PrivateKey::new_from_random();
    let public_key = private_key.public_key();

    let (device, addresses) = devices_proxy(handle)
        .create(account_number.to_string(), public_key)
        .await
        .context("Failed to register device")?;

    let device_data = DeviceData::from_registration(device, addresses, private_key);

    device_data.save().context("Failed to save device data")?;
    Ok(device_data)
}

pub async fn remove_device(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
    device_id: &str,
) -> Result<()> {
    devices_proxy(handle)
        .remove(account_number.to_string(), device_id.to_string())
        .await
        .context("Failed to remove device")
}

pub async fn list_devices(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<Vec<mullvad_types::device::Device>> {
    devices_proxy(handle)
        .list(account_number.to_string())
        .await
        .context("Failed to list devices")
}

async fn load_verified_device(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<Option<DeviceData>> {
    let Some(device) = DeviceData::load()? else {
        return Ok(None);
    };

    match devices_proxy(handle)
        .get(account_number.to_string(), device.device_id.clone())
        .await
    {
        Ok(_) => {
            tracing::info!(
                "Device verified: {} ({})",
                device.device_name,
                device.device_id
            );
            Ok(Some(device))
        }
        Err(mullvad_api::rest::Error::ApiError(_, code))
            if code == mullvad_api::DEVICE_NOT_FOUND =>
        {
            tracing::warn!("Stored device was removed from the account. Re-registering...");
            DeviceData::delete()?;
            Ok(None)
        }
        Err(error) => Err(error).context("Failed to verify stored device"),
    }
}

async fn register_fresh_device(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<DeviceData> {
    tracing::info!("Registering new device with Mullvad API...");
    let device = register_device(handle, account_number).await?;
    tracing::info!(
        "Device registered: {} ({})",
        device.device_name,
        device.device_id
    );
    Ok(device)
}

async fn fetch_existing_device_from_account(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<Option<DeviceData>> {
    let devices = list_devices(handle, account_number).await?;

    if devices.is_empty() {
        tracing::info!("No existing devices found on account");
        return Ok(None);
    }

    let existing_device = &devices[0];
    tracing::info!(
        "Found existing device on account: {} ({}). Loading keys...",
        existing_device.name,
        existing_device.id
    );

    if let Some(local_device) = DeviceData::load()? {
        if local_device.device_id == existing_device.id {
            tracing::info!("Local keys match existing device - using them");
            return Ok(Some(local_device));
        }
        tracing::warn!(
            "Local device ID {} doesn't match account device ID {}. \
            Local keys won't work with this device.",
            local_device.device_id,
            existing_device.id
        );
    }

    tracing::warn!(
        "Found device {} on account but no matching local keys. \
        Cannot use existing device without its private key.",
        existing_device.id
    );
    Ok(None)
}

pub async fn ensure_device(
    handle: &mullvad_api::rest::MullvadRestHandle,
    account_number: &str,
) -> Result<DeviceData> {
    if let Some(device) = load_verified_device(handle, account_number).await? {
        return Ok(device);
    }
    if let Some(device) = fetch_existing_device_from_account(handle, account_number).await? {
        return Ok(device);
    }
    register_fresh_device(handle, account_number).await
}
