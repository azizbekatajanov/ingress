package main

import "github.com/zalando/go-keyring"

// Credentials stores VPN profile passwords in the OS-native secure store
// (Keychain on macOS, Credential Manager on Windows, Secret Service/libsecret on Linux)
// instead of profiles.json, so the user isn't re-prompted on every connect.
const keyringService = "ingress"

func SavePassword(profileID, password string) error {
	if password == "" {
		return DeletePassword(profileID)
	}
	return keyring.Set(keyringService, profileID, password)
}

func LoadPassword(profileID string) (string, error) {
	pw, err := keyring.Get(keyringService, profileID)
	if err == keyring.ErrNotFound {
		return "", nil
	}
	return pw, err
}

// The IPsec pre-shared key is a second secret of the same profile, kept in
// its own keychain item so it never mixes with the password.
func pskAccount(profileID string) string { return profileID + "/psk" }

func SavePSK(profileID, psk string) error {
	if psk == "" {
		return DeletePSK(profileID)
	}
	return keyring.Set(keyringService, pskAccount(profileID), psk)
}

func LoadPSK(profileID string) (string, error) {
	psk, err := keyring.Get(keyringService, pskAccount(profileID))
	if err == keyring.ErrNotFound {
		return "", nil
	}
	return psk, err
}

func DeletePSK(profileID string) error {
	err := keyring.Delete(keyringService, pskAccount(profileID))
	if err == keyring.ErrNotFound {
		return nil
	}
	return err
}

func DeletePassword(profileID string) error {
	err := keyring.Delete(keyringService, profileID)
	if err == keyring.ErrNotFound {
		return nil
	}
	return err
}
