import { getCredentials } from "./models/credentials";
import { Encryption } from "./models/encryption";
import { EntryStorage, ManagedStorage } from "./models/storage";
import { Dropbox, Drive, OneDrive } from "./models/backup";
import {
  getSiteName,
  getMatchedEntries,
  getCurrentTab,
  okToInjectContentScript,
  isSecureAutofillTarget,
} from "./utils";
import { CodeState } from "./models/otp";

import { getOTPAuthPerLineFromOPTAuthMigration } from "./models/migration";
import { isChrome, isFirefox } from "./browser";
import { UserSettings } from "./models/settings";

// MV3 service workers are terminated when idle, so anything kept in a module
// variable can vanish between "user starts a QR scan" and "capture arrives".
// Keep the tab in session storage instead (cleared when the browser closes).
async function getContentTab(): Promise<chrome.tabs.Tab | undefined> {
  const { contentTab } = await chrome.storage.session.get("contentTab");
  return contentTab as chrome.tabs.Tab | undefined;
}

async function setContentTab(tab: chrome.tabs.Tab | undefined) {
  if (tab) {
    await chrome.storage.session.set({ contentTab: tab });
  } else {
    await chrome.storage.session.remove("contentTab");
  }
}

// The passphrase cache must never be readable from content scripts running
// inside web pages. This is already the default for storage.session, but we
// state it explicitly so a future default change cannot silently expose it.
try {
  if (typeof chrome.storage.session.setAccessLevel === "function") {
    chrome.storage.session.setAccessLevel({
      accessLevel: "TRUSTED_CONTEXTS",
    });
  }
} catch (error) {
  console.warn("Could not restrict session storage access level", error);
}

// Actions a content script (running inside a web page) is allowed to request.
// Everything else (passphrase caching, locking, OAuth, ...) is privileged and
// may only come from our own extension pages.
const CONTENT_SCRIPT_ACTIONS = new Set(["getCapture", "getTotp"]);

function isFromExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  return (
    sender.id === chrome.runtime.id &&
    typeof sender.url === "string" &&
    sender.url.startsWith(chrome.runtime.getURL(""))
  );
}

chrome.runtime.onMessage.addListener(async (message, sender) => {
  if (
    sender.id !== chrome.runtime.id ||
    !message ||
    typeof message.action !== "string"
  ) {
    return;
  }

  const trusted = isFromExtensionPage(sender);
  if (!trusted) {
    const allowedForContentScript =
      CONTENT_SCRIPT_ACTIONS.has(message.action) && Boolean(sender.tab);
    if (!allowedForContentScript) {
      console.warn("Ignoring privileged message from untrusted sender");
      return;
    }
  }

  await UserSettings.updateItems();

  if (message.action === "getCapture") {
    if (!sender.tab) {
      return;
    }
    const url = await getCapture(sender.tab);
    const contentTab = await getContentTab();
    if (contentTab && contentTab.id) {
      message.info.url = url;
      chrome.tabs.sendMessage(contentTab.id, {
        action: "sendCaptureUrl",
        info: message.info,
      });
    }
  } else if (message.action === "getTotp") {
    if (typeof message.info === "string") {
      getTotp(message.info);
    }
  } else if (message.action === "cachePassphrase") {
    chrome.storage.session.set({
      cachedPassphrase: message.value,
      cachedKeyId: message.keyId,
    });
    chrome.alarms.clear("autolock");
    setAutolock();
  } else if (["dropbox", "drive", "onedrive"].indexOf(message.action) > -1) {
    getBackupToken(message.action);
  } else if (message.action === "lock") {
    chrome.storage.session.set({ cachedPassphrase: null, cachedKeyId: null });
  } else if (message.action === "resetAutolock") {
    chrome.alarms.clear("autolock");
    setAutolock();
  } else if (message.action === "updateContentTab") {
    await setContentTab(message.data);
  } else if (message.action === "updateContextMenu") {
    updateContextMenu();
  }

  // https://stackoverflow.com/a/56483156
  return true;
});

chrome.alarms.onAlarm.addListener(async () => {
  chrome.storage.session.set({ cachedPassphrase: null, cachedKeyId: null });
  const contentTab = await getContentTab();
  if (contentTab && contentTab.id) {
    chrome.tabs.sendMessage(contentTab.id, { action: "stopCapture" });
  }
  chrome.runtime.sendMessage({ action: "stopImport" });

  // https://stackoverflow.com/a/56483156
  return true;
});

async function getCapture(tab: chrome.tabs.Tab) {
  const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, {
    format: "png",
  });

  return dataUrl;
}

async function getTotp(text: string, silent = false) {
  const contentTab = await getContentTab();
  if (!contentTab || !contentTab.id || !text) {
    return false;
  }
  const id = contentTab.id;

  if (text.indexOf("otpauth://") !== 0) {
    if (text.indexOf("otpauth-migration://") === 0) {
      const otpUrls = getOTPAuthPerLineFromOPTAuthMigration(text);
      if (otpUrls.length === 0) {
        !silent && chrome.tabs.sendMessage(id, { action: "errorenc" });
        return false;
      }

      const getTotpPromises: Array<Promise<boolean>> = [];
      for (const otpUrl of otpUrls) {
        getTotpPromises.push(getTotp(otpUrl, true));
      }

      const getTotpResults = await Promise.allSettled(getTotpPromises);
      // Promise.allSettled() resolves to result *objects*, which are always
      // truthy, so the old `!res` check never counted a single failure and
      // the "migration failed / partly failed" messages could never show.
      const failedCount = getTotpResults.filter(
        (res) => res.status !== "fulfilled" || !res.value
      ).length;
      if (failedCount === otpUrls.length) {
        !silent && chrome.tabs.sendMessage(id, { action: "migrationfail" });
        return false;
      }

      if (failedCount > 0) {
        !silent &&
          chrome.tabs.sendMessage(id, { action: "migrationpartlyfail" });
        return true;
      }

      !silent && chrome.tabs.sendMessage(id, { action: "migrationsuccess" });
      return true;
    } else if (text === "error decoding QR Code") {
      !silent && chrome.tabs.sendMessage(id, { action: "errorqr" });
      return false;
    } else {
      !silent && chrome.tabs.sendMessage(id, { action: "text", text });
      return true;
    }
  } else {
    let uri = text.split("otpauth://")[1];
    let type = uri.substr(0, 4).toLowerCase();
    uri = uri.substr(5);
    let label = uri.split("?")[0];
    const parameterPart = uri.split("?")[1];
    if (!label || !parameterPart) {
      !silent && chrome.tabs.sendMessage(id, { action: "errorqr" });
      return false;
    } else {
      let secret = "";
      let account: string | undefined;
      let issuer: string | undefined;
      let algorithm: string | undefined;
      let period: number | undefined;
      let digits: number | undefined;

      try {
        label = decodeURIComponent(label);
      } catch (error) {
        console.error(error);
      }
      if (label.indexOf(":") !== -1) {
        issuer = label.split(":")[0];
        account = label.split(":")[1];
      } else {
        account = label;
      }
      const parameters = parameterPart.split("&");
      const {
        cachedPassphrase,
        cachedKeyId,
      } = await chrome.storage.session.get();
      parameters.forEach((item) => {
        const parameter = item.split("=");
        if (parameter[0].toLowerCase() === "secret") {
          secret = parameter[1];
        } else if (parameter[0].toLowerCase() === "issuer") {
          try {
            issuer = decodeURIComponent(parameter[1]);
          } catch {
            issuer = parameter[1];
          }
          issuer = issuer.replace(/\+/g, " ");
        } else if (parameter[0].toLowerCase() === "counter") {
          // let counter = Number(parameter[1]);
          // counter = isNaN(counter) || counter < 0 ? 0 : counter;
        } else if (parameter[0].toLowerCase() === "period") {
          period = Number(parameter[1]);
          period =
            isNaN(period) || period < 0 || period > 60 || 60 % period !== 0
              ? undefined
              : period;
        } else if (parameter[0].toLowerCase() === "digits") {
          digits = Number(parameter[1]);
          digits = isNaN(digits) || digits === 0 ? 6 : digits;
        } else if (parameter[0].toLowerCase() === "algorithm") {
          algorithm = parameter[1];
        }
      });

      if (!secret) {
        !silent && chrome.tabs.sendMessage(id, { action: "errorqr" });
        return false;
      } else if (
        !/^[0-9a-f]+$/i.test(secret) &&
        !/^[2-7a-z]+=*$/i.test(secret)
      ) {
        !silent && chrome.tabs.sendMessage(id, { action: "secretqr", secret });
        return false;
      } else {
        const encryption = new Encryption(cachedPassphrase, cachedKeyId);
        const hash = crypto.randomUUID();
        if (
          !/^[2-7a-z]+=*$/i.test(secret) &&
          /^[0-9a-f]+$/i.test(secret) &&
          type === "totp"
        ) {
          type = "hex";
        } else if (
          !/^[2-7a-z]+=*$/i.test(secret) &&
          /^[0-9a-f]+$/i.test(secret) &&
          type === "hotp"
        ) {
          type = "hhex";
        }
        const entryData: { [hash: string]: RawOTPStorage } = {};
        entryData[hash] = {
          account,
          hash,
          issuer,
          secret,
          type,
          encrypted: false,
          index: 0,
          counter: 0,
          pinned: false,
        };
        if (period) {
          entryData[hash].period = period;
        }
        if (digits) {
          entryData[hash].digits = digits;
        }
        if (algorithm) {
          entryData[hash].algorithm = algorithm;
        }
        if (
          // If the entries are encrypted and we aren't unlocked, error.
          (await EntryStorage.hasEncryptionKey()) !==
          encryption.getEncryptionStatus()
        ) {
          !silent && chrome.tabs.sendMessage(id, { action: "errorenc" });
          return false;
        }
        await EntryStorage.import(encryption, entryData);
        !silent && chrome.tabs.sendMessage(id, { action: "added", account });
        return true;
      }
    }
  }
}

type OAuthService = "dropbox" | "drive" | "onedrive";

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  bytes.forEach((byte) => (binary += String.fromCharCode(byte)));
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

// PKCE (RFC 7636): binds the authorization code to this browser instance so a
// code intercepted on the redirect (e.g. via the authenticator.cc relay page)
// cannot be redeemed by anyone else.
async function createPkcePair() {
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  return { verifier, challenge: base64Url(new Uint8Array(digest)) };
}

// Secrets and codes belong in the POST body, never in the URL (URLs end up in
// logs, history and proxies).
async function postForm(url: string, params: Record<string, string>) {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(params).toString(),
  });
  return response.json();
}

async function getBackupToken(service: string) {
  if (isChrome && service === "drive") {
    chrome.identity.getAuthToken(
      {
        interactive: true,
        scopes: ["https://www.googleapis.com/auth/drive.file"],
      },
      (value) => {
        if (!value) {
          return false;
        }
        UserSettings.items.driveToken = value;
        UserSettings.commitItems();
        chrome.runtime.sendMessage({ action: "drivetoken", value });
        return true;
      }
    );
    return;
  }

  if (service !== "dropbox" && service !== "drive" && service !== "onedrive") {
    return;
  }

  try {
    await runOAuthFlow(service);
  } catch (error) {
    // The user closing the consent window rejects launchWebAuthFlow.
    console.error(error);
  }
}

async function runOAuthFlow(service: OAuthService) {
  const credentials = getCredentials();
  const state = crypto.randomUUID();
  const authUrl = new URL(
    service === "dropbox"
      ? "https://www.dropbox.com/oauth2/authorize"
      : service === "drive"
      ? "https://accounts.google.com/o/oauth2/v2/auth"
      : "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
  );

  let redirectUri = chrome.identity.getRedirectURL();
  let verifier = "";
  const oneDriveScope = `https://graph.microsoft.com/Files.ReadWrite${
    UserSettings.items.oneDriveBusiness !== true ? ".AppFolder" : ""
  } https://graph.microsoft.com/User.Read offline_access`;

  // Every provider now uses the authorization-code flow with PKCE. Dropbox
  // used the deprecated implicit flow, which puts the access token itself in
  // the redirect URL fragment.
  const pkce = await createPkcePair();
  verifier = pkce.verifier;

  if (service === "dropbox") {
    authUrl.search = new URLSearchParams({
      response_type: "code",
      client_id: credentials.dropbox.client_id,
      redirect_uri: redirectUri,
      state,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
    }).toString();
  } else if (service === "drive") {
    if (navigator.userAgent.indexOf("Edg") !== -1) {
      redirectUri = "https://authenticator.cc/oauth-edge";
    } else if (!isFirefox) {
      redirectUri = "https://authenticator.cc/oauth";
    }

    authUrl.search = new URLSearchParams({
      response_type: "code",
      access_type: "offline",
      client_id: credentials.drive.client_id,
      scope: "https://www.googleapis.com/auth/drive.file",
      prompt: "consent",
      redirect_uri: redirectUri,
      state,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
    }).toString();
  } else {
    authUrl.search = new URLSearchParams({
      client_id: credentials.onedrive.client_id,
      response_type: "code",
      redirect_uri: redirectUri,
      scope: oneDriveScope,
      response_mode: "query",
      prompt: "consent",
      state,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
    }).toString();
  }

  const responseUrl = await chrome.identity.launchWebAuthFlow({
    url: authUrl.toString(),
    interactive: true,
  });
  if (!responseUrl) {
    return;
  }

  const parsed = new URL(responseUrl);
  const params = parsed.searchParams;

  if (params.get("error")) {
    console.error(params.get("error_description") || params.get("error"));
    return;
  }

  // CSRF protection. The Google flow on non-Chrome browsers goes through the
  // third-party relay page https://authenticator.cc/oauth, which we cannot
  // verify forwards `state`; there the state is checked only if it is present
  // and PKCE protects the exchange. Every other flow redirects straight back
  // to the extension, so state is mandatory.
  const returnedState = params.get("state");
  const stateOptional =
    service === "drive" && redirectUri.startsWith("https://authenticator.cc/");
  if (returnedState ? returnedState !== state : !stateOptional) {
    console.error("OAuth state mismatch, ignoring response");
    return;
  }

  await UserSettings.updateItems();

  const code = params.get("code");
  if (!code) {
    return;
  }

  if (service === "dropbox") {
    // Public client: PKCE replaces the client secret.
    const res = await postForm("https://api.dropboxapi.com/oauth2/token", {
      client_id: credentials.dropbox.client_id,
      code,
      redirect_uri: redirectUri,
      grant_type: "authorization_code",
      code_verifier: verifier,
    });

    if (res.error || !res.access_token) {
      console.error(res.error_description || res.error);
      return;
    }

    UserSettings.items.dropboxToken = res.access_token;
    await UserSettings.commitItems();
    await uploadBackup("dropbox");
  } else if (service === "drive") {
    const res = await postForm("https://www.googleapis.com/oauth2/v4/token", {
      client_id: credentials.drive.client_id,
      client_secret: credentials.drive.client_secret,
      code,
      redirect_uri: redirectUri,
      grant_type: "authorization_code",
      code_verifier: verifier,
    });

    if (res.error) {
      console.error(res.error_description);
      return;
    }

    UserSettings.items.driveToken = res.access_token;
    UserSettings.items.driveRefreshToken = res.refresh_token;
    await UserSettings.commitItems();
    await uploadBackup("drive");
  } else {
    // The previous implementation POSTed to this endpoint with NO body at
    // all, so the code could never be exchanged for a token.
    const res = await postForm(
      "https://login.microsoftonline.com/common/oauth2/v2.0/token",
      {
        client_id: credentials.onedrive.client_id,
        client_secret: credentials.onedrive.client_secret,
        scope: oneDriveScope,
        code,
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
        code_verifier: verifier,
      }
    );

    if (res.error) {
      console.error(res.error_description);
      return;
    }

    UserSettings.items.oneDriveToken = res.access_token;
    UserSettings.items.oneDriveRefreshToken = res.refresh_token;
    await UserSettings.commitItems();
    await uploadBackup("onedrive");
  }
}

async function uploadBackup(service: string) {
  const { cachedPassphrase, cachedKeyId } = await chrome.storage.session.get();
  const encryption = new Encryption(cachedPassphrase, cachedKeyId);

  switch (service) {
    case "dropbox":
      await new Dropbox().upload(encryption);
      break;

    case "drive":
      await new Drive().upload(encryption);
      break;

    case "onedrive":
      await new OneDrive().upload(encryption);
      break;

    default:
      break;
  }
}

// Show issue page after first install
chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason !== "install") {
    return;
  } else if (await ManagedStorage.get("disableInstallHelp", false)) {
    return;
  }

  let url: string | null = null;

  if (isChrome) {
    url = "https://otp.ee/chromeissues";
  }

  if (url) {
    chrome.tabs.create({ url, active: true });
  }

  // https://stackoverflow.com/a/56483156
  return true;
});

chrome.commands.onCommand.addListener(async (command: string) => {
  const { cachedPassphrase, cachedKeyId } = await chrome.storage.session.get();

  let tab: chrome.tabs.Tab | undefined;

  switch (command) {
    case "scan-qr":
      if (cachedPassphrase === null || cachedPassphrase === undefined) {
        return;
      }

      tab = await getCurrentTab();
      if (okToInjectContentScript(tab)) {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          files: ["/dist/content.js"],
        });
        await chrome.scripting.insertCSS({
          target: { tabId: tab.id },
          files: ["/css/content.css"],
        });

        await setContentTab(tab);
        chrome.tabs.sendMessage(tab.id, { action: "capture" });
      }
      break;

    case "autofill":
      tab = await getCurrentTab();
      // Autofill pastes a live one-time code into the page without any
      // review, so only do it on secure origins and only for entries whose
      // issuer matches the page's *hostname* (a page controls its own
      // <title>, so title matching is not trustworthy here).
      if (okToInjectContentScript(tab) && isSecureAutofillTarget(tab.url)) {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          files: ["/dist/content.js"],
        });
        await chrome.scripting.insertCSS({
          target: { tabId: tab.id },
          files: ["/css/content.css"],
        });

        await setContentTab(tab);

        const siteName = await getSiteName();
        const entries = await EntryStorage.get();
        const matchedEntries = getMatchedEntries(siteName, entries, {
          strict: true,
        });

        if (matchedEntries && matchedEntries.length === 1) {
          const entry = matchedEntries[0];
          const encryption = new Encryption(cachedPassphrase, cachedKeyId);
          entry.applyEncryption(encryption);

          if (
            entry.code !== CodeState.Encrypted &&
            entry.code !== CodeState.Invalid
          ) {
            chrome.tabs.sendMessage(tab.id, {
              action: "pastecode",
              code: matchedEntries[0].code,
            });
          }
        }
      }
      break;

    default:
      break;
  }

  // https://stackoverflow.com/a/56483156
  return true;
});

async function setAutolock() {
  const enforcedAutolock = Number(
    await ManagedStorage.get("enforceAutolock", false)
  );

  if (enforcedAutolock && enforcedAutolock > 0) {
    chrome.alarms.create("autolock", { delayInMinutes: enforcedAutolock });
    return;
  }

  // Set default autolock value
  if (UserSettings.items.autolock === undefined) {
    UserSettings.items.autolock = 30;
  }

  if (Number(UserSettings.items.autolock) > 0) {
    chrome.alarms.create("autolock", {
      delayInMinutes: Number(UserSettings.items.autolock),
    });
  }
}

async function updateContextMenu() {
  chrome.permissions.contains(
    {
      permissions: ["contextMenus"],
    },
    (result) => {
      if (result) {
        if (UserSettings.items.enableContextMenu === true) {
          chrome.contextMenus.removeAll();
          chrome.contextMenus.create({
            id: "otpContextMenu",
            title: chrome.i18n.getMessage("extName"),
            contexts: ["all"],
          });
          chrome.contextMenus.onClicked.addListener((info, tab) => {
            let popupUrl = "view/popup.html?popup=true";
            if (tab && tab.url && tab.title) {
              popupUrl +=
                "&url=" +
                encodeURIComponent(tab.url) +
                "&title=" +
                encodeURIComponent(tab.title);
            }
            let windowType;
            if (isFirefox) {
              windowType = "detached_panel";
            } else {
              windowType = "panel";
            }
            chrome.windows.create({
              url: chrome.runtime.getURL(popupUrl),
              type: windowType as chrome.windows.createTypeEnum,
              height: 400,
              width: 320,
            });

            // https://stackoverflow.com/a/56483156
            return true;
          });
        } else {
          chrome.contextMenus.removeAll();
        }
      }
    }
  );
}

updateContextMenu();
