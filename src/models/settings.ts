export enum StorageLocation {
  Sync = "sync",
  Local = "local",
}

interface UserSettingsData {
  // local settings
  lastRemindingBackupTime?: number;
  offset?: number;
  storageLocation?: StorageLocation;

  // syncable settings
  advisorIgnoreList?: string[];
  autofill?: boolean;
  autolock?: number;
  enableContextMenu?: boolean;
  encodedPhrase?: string;
  smartFilter?: boolean;
  theme?: string;
  zoom?: number;
}

// Settings and OAuth tokens left behind by the removed cloud backup feature
// (Google Drive, Dropbox, OneDrive). They are no longer part of
// UserSettingsData and are deleted by removeLegacyBackupSettings().
// Until that has run they must still be treated as LOCAL: if they were not,
// the next settings save could copy a token into the browser's synced storage.
const LEGACY_BACKUP_SETTINGS = [
  "driveEncrypted",
  "driveFolder",
  "driveRefreshToken",
  "driveRevoked",
  "driveToken",
  "dropboxEncrypted",
  "dropboxRevoked",
  "dropboxToken",
  "oneDriveBusiness",
  "oneDriveEncrypted",
  "oneDriveRevoked",
  "oneDriveRefreshToken",
  "oneDriveToken",
];

// Maybe we can have a better way to define this
const LocalUserSettingsDataKeys = [
  "lastRemindingBackupTime",
  "offset",
  "storageLocation",
  ...LEGACY_BACKUP_SETTINGS,
];

export class UserSettings {
  static items: UserSettingsData = {};

  static async updateItems() {
    UserSettings.items = await UserSettings.getAllItems();
  }

  static async convertFromLocalStorage(
    data: Storage,
    location: StorageLocation
  ) {
    const settings: UserSettingsData = {};

    for (const key in data) {
      if (isBooleanOption(key)) {
        settings[key] = data[key] === "true";
      } else if (isNumberOption(key)) {
        settings[key] = Number(data[key]);
      } else if (isJSONOption(key)) {
        settings[key] = JSON.parse(data[key]);
      } else {
        settings[key as keyof UserSettingsData] = data[key];
      }
    }

    settings.storageLocation = location;
    UserSettings.items = settings;
    await UserSettings.commitItems();
  }

  static async commitItems() {
    const storageLocation =
      UserSettings.items.storageLocation || StorageLocation.Local;

    if (storageLocation === StorageLocation.Local) {
      await chrome.storage[storageLocation].set({
        // JSON.parse(JSON.stringify()) strips functions (e.g. getItem, setItem, ...) which may have been added to the object.
        // Without this, a crash may occur as chrome.storage throws an error when trying to serialize a function.
        UserSettings: JSON.parse(JSON.stringify(UserSettings.items)),
      });
    } else {
      const { syncableSettings, localSettings } = UserSettings.splitSettings(
        UserSettings.items
      );

      await Promise.all([
        chrome.storage[StorageLocation.Local].set({
          UserSettings: JSON.parse(JSON.stringify(localSettings)),
        }),
        chrome.storage[StorageLocation.Sync].set({
          UserSettings: JSON.parse(JSON.stringify(syncableSettings)),
        }),
      ]);
    }

    await UserSettings.updateItems();
  }

  static async removeItem(key: keyof UserSettingsData) {
    // Work on the merged (local + sync) view and write both areas back.
    //
    // The previous implementation loaded only ONE storage area into
    // `UserSettings.items` and then called commitItems(), which rewrites
    // BOTH areas. Removing e.g. `encodedPhrase` (synced) therefore wiped all
    // local-only settings (storageLocation, offset, backup tokens, ...), and
    // removing a local key wiped all synced settings.
    await UserSettings.updateItems();
    delete UserSettings.items[key];

    await UserSettings.commitItems();
  }

  /**
   * Deletes the tokens and settings of the removed cloud backup feature from
   * BOTH storage areas. Reads each area directly instead of the merged view so
   * that nothing is copied from one area to the other. Writes only when there
   * is something to remove, so it is cheap to call on every start-up.
   */
  static async removeLegacyBackupSettings() {
    let changed = false;

    for (const location of [StorageLocation.Local, StorageLocation.Sync]) {
      try {
        const data = await UserSettings.getStorageData(location);
        const legacyKeys = LEGACY_BACKUP_SETTINGS.filter((key) => key in data);
        if (legacyKeys.length === 0) {
          continue;
        }

        for (const key of legacyKeys) {
          delete (data as Record<string, unknown>)[key];
        }
        await chrome.storage[location].set({ UserSettings: data });
        changed = true;
      } catch (error) {
        // e.g. sync storage unavailable; the other area is still cleaned.
        console.warn(`Could not clean legacy settings in ${location}`, error);
      }
    }

    if (changed) {
      await UserSettings.updateItems();
    }
  }

  private static async getStorageData(location: StorageLocation) {
    const storageData: UserSettingsData =
      (await chrome.storage[location].get("UserSettings"))?.UserSettings || {};

    return storageData;
  }

  private static splitSettings(storageData: UserSettingsData) {
    const syncableSettings: UserSettingsData = Object.assign({}, storageData);
    const localSettings: UserSettingsData = Object.assign({}, storageData);

    let key: keyof UserSettingsData;
    for (key in storageData) {
      if (LocalUserSettingsDataKeys.includes(key)) {
        delete syncableSettings[key];
      } else {
        delete localSettings[key];
      }
    }

    return {
      syncableSettings,
      localSettings,
    };
  }

  private static async getAllItems() {
    const localSettings = await UserSettings.getStorageData(
      StorageLocation.Local
    );
    const storageLocation =
      localSettings.storageLocation || StorageLocation.Local;

    if (storageLocation === StorageLocation.Local) {
      return localSettings;
    }

    const syncableSettings = await UserSettings.getStorageData(
      StorageLocation.Sync
    );
    return { ...syncableSettings, ...localSettings };
  }
}

type BooleanOption = "autofill" | "enableContextMenu" | "smartFilter";

type NumberOption = "autolock" | "lastRemindingBackupTime" | "offset" | "zoom";

type JSONOption = "advisorIgnoreList";

function isBooleanOption(key: string): key is BooleanOption {
  return ["autofill", "enableContextMenu", "smartFilter"].includes(key);
}

function isNumberOption(key: string): key is NumberOption {
  return ["autolock", "lastRemindingBackupTime", "offset", "zoom"].includes(
    key
  );
}

function isJSONOption(key: string): key is JSONOption {
  return ["advisorIgnoreList"].includes(key);
}
