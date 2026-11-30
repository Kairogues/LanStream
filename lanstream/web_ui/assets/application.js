// LanStream vanilla JavaScript workspace controller driven by the local raw-socket UI Bridge.
"use strict";

(function initializeLanStreamWorkspace() {
  const authViewElement = document.getElementById("auth-view");
  const workspaceViewElement = document.getElementById("workspace-view");
  const connectFormElement = document.getElementById("connect-form");
  const serverAddressInputElement = document.getElementById("server-address-input");
  const usernameInputElement = document.getElementById("username-input");
  const passwordInputElement = document.getElementById("password-input");
  const connectButtonElement = document.getElementById("connect-button");
  const authErrorBannerElement = document.getElementById("auth-error-banner");
  const authNoticeBannerElement = document.getElementById("auth-notice-banner");
  const authBridgeStatusElement = document.getElementById("auth-bridge-status");

  const sseStatusPillElement = document.getElementById("sse-status-pill");
  const sessionFingerprintElement = document.getElementById("session-fingerprint-value");
  const currentUserAvatarElement = document.getElementById("current-user-avatar");
  const currentUserNameElement = document.getElementById("current-user-name");
  const currentUserStatusPillElement = document.getElementById("current-user-status-pill");
  const currentUserEndpointElement = document.getElementById("current-user-endpoint");
  const onlineUsersCountElement = document.getElementById("online-users-count");
  const onlineUsersListElement = document.getElementById("online-users-list");
  const disconnectButtonElement = document.getElementById("disconnect-button");

  const connectedServerEndpointElement = document.getElementById("connected-server-endpoint");
  const controlPlanePortElement = document.getElementById("control-plane-port-value");
  const serverUdpPortElement = document.getElementById("server-udp-port-value");
  const metricSessionIdElement = document.getElementById("metric-session-id");
  const metricLocalUdpElement = document.getElementById("metric-local-udp");
  const metricOnlineCountElement = document.getElementById("metric-online-count");

  const AVATAR_COLOR_PALETTE = [
    { background: "#dbeafe", border: "#bfdbfe", foreground: "#1e40af" },
    { background: "#d1fae5", border: "#a7f3d0", foreground: "#065f46" },
    { background: "#fef3c7", border: "#fde68a", foreground: "#92400e" },
    { background: "#ede9fe", border: "#ddd6fe", foreground: "#5b21b6" },
    { background: "#fce7f3", border: "#fbcfe8", foreground: "#9d174d" },
    { background: "#e0f2fe", border: "#bae6fd", foreground: "#075985" },
  ];

  const workspaceState = {
    isConnected: false,
    isEncrypted: false,
    session: null,
    onlineUsers: [],
    hasPrefilledServerAddress: false,
  };

  function computeUserInitials(username) {
    const trimmedName = String(username || "").trim();
    if (!trimmedName) {
      return "?";
    }
    const nameParts = trimmedName.split(/[\s._-]+/).filter(Boolean);
    if (nameParts.length >= 2) {
      return (nameParts[0][0] + nameParts[1][0]).toUpperCase();
    }
    return trimmedName.slice(0, 2).toUpperCase();
  }

  function selectAvatarColors(username) {
    let characterHash = 0;
    const usernameText = String(username || "");
    for (let characterIndex = 0; characterIndex < usernameText.length; characterIndex += 1) {
      characterHash = (characterHash * 31 + usernameText.charCodeAt(characterIndex)) % 997;
    }
    return AVATAR_COLOR_PALETTE[characterHash % AVATAR_COLOR_PALETTE.length];
  }

  function setAuthBanner(activeBannerElement, inactiveBannerElement, bannerMessage) {
    inactiveBannerElement.hidden = true;
    inactiveBannerElement.textContent = "";
    if (!bannerMessage) {
      activeBannerElement.hidden = true;
      activeBannerElement.textContent = "";
      return;
    }
    activeBannerElement.textContent = bannerMessage;
    activeBannerElement.hidden = false;
  }

  function showAuthErrorMessage(errorMessage) {
    setAuthBanner(authErrorBannerElement, authNoticeBannerElement, errorMessage);
  }

  function showAuthNoticeMessage(noticeMessage) {
    setAuthBanner(authNoticeBannerElement, authErrorBannerElement, noticeMessage);
  }

  function prefillServerAddressFromDefaults(defaultsObject) {
    if (workspaceState.hasPrefilledServerAddress || !defaultsObject) {
      return;
    }
    if (serverAddressInputElement.value.trim()) {
      workspaceState.hasPrefilledServerAddress = true;
      return;
    }
    const defaultHost = defaultsObject.server_host || "127.0.0.1";
    const defaultPort = defaultsObject.server_control_plane_port || 9000;
    serverAddressInputElement.value = `${defaultHost}:${defaultPort}`;
    workspaceState.hasPrefilledServerAddress = true;
  }

  function renderOnlineUsersList() {
    const onlineUsers = workspaceState.onlineUsers;
    const onlineCountText = String(onlineUsers.length);
    onlineUsersCountElement.textContent = onlineCountText;
    metricOnlineCountElement.textContent = onlineCountText;
    onlineUsersListElement.textContent = "";

    if (!onlineUsers.length) {
      const emptyItemElement = document.createElement("li");
      emptyItemElement.className = "online-users-empty";
      emptyItemElement.textContent = "Waiting for online Users...";
      onlineUsersListElement.appendChild(emptyItemElement);
      return;
    }

    const activeUsername = workspaceState.session ? workspaceState.session.username : null;

    onlineUsers.forEach((presenceEntry) => {
      const listItemElement = document.createElement("li");
      listItemElement.className = "online-user-row";

      const avatarWrapperElement = document.createElement("div");
      avatarWrapperElement.className = "avatar-wrapper";

      const avatarCircleElement = document.createElement("div");
      avatarCircleElement.className = "user-avatar";
      avatarCircleElement.setAttribute("aria-hidden", "true");
      avatarCircleElement.textContent = computeUserInitials(presenceEntry.username);

      const isCurrentUser = presenceEntry.username === activeUsername;
      if (isCurrentUser) {
        avatarCircleElement.classList.add("user-avatar-self");
      } else {
        const avatarColors = selectAvatarColors(presenceEntry.username);
        avatarCircleElement.style.backgroundColor = avatarColors.background;
        avatarCircleElement.style.borderColor = avatarColors.border;
        avatarCircleElement.style.color = avatarColors.foreground;
      }

      const onlineDotElement = document.createElement("span");
      onlineDotElement.className = "online-status-dot";
      onlineDotElement.setAttribute("aria-hidden", "true");

      avatarWrapperElement.appendChild(avatarCircleElement);
      avatarWrapperElement.appendChild(onlineDotElement);

      const userInfoElement = document.createElement("div");
      userInfoElement.className = "online-user-info";

      const userHeaderElement = document.createElement("div");
      userHeaderElement.className = "online-user-header";

      const usernameSpanElement = document.createElement("span");
      usernameSpanElement.className = "online-user-name";
      usernameSpanElement.textContent = presenceEntry.username;
      userHeaderElement.appendChild(usernameSpanElement);

      if (isCurrentUser) {
        const selfTagElement = document.createElement("span");
        selfTagElement.className = "self-indicator-tag";
        selfTagElement.textContent = "You";
        userHeaderElement.appendChild(selfTagElement);
      }

      const endpointSubtitleElement = document.createElement("div");
      endpointSubtitleElement.className = "endpoint-subtitle mono-text";
      endpointSubtitleElement.textContent =
        `${presenceEntry.ip_address} · UDP ${presenceEntry.data_plane_udp_port}`;

      userInfoElement.appendChild(userHeaderElement);
      userInfoElement.appendChild(endpointSubtitleElement);

      listItemElement.appendChild(avatarWrapperElement);
      listItemElement.appendChild(userInfoElement);
      onlineUsersListElement.appendChild(listItemElement);
    });
  }

  function renderWorkspaceView() {
    if (!workspaceState.isConnected || !workspaceState.session) {
      workspaceViewElement.hidden = true;
      authViewElement.hidden = false;
      return;
    }

    const activeSession = workspaceState.session;
    authViewElement.hidden = true;
    workspaceViewElement.hidden = false;

    sessionFingerprintElement.textContent = activeSession.session_key_fingerprint || "----";
    currentUserAvatarElement.textContent = computeUserInitials(activeSession.username);
    currentUserNameElement.textContent = activeSession.username;
    currentUserStatusPillElement.textContent =
      activeSession.registration_status === "registered" ? "Registered" : "Signed In";
    currentUserEndpointElement.textContent =
      `${activeSession.local_ip_address} · UDP ${activeSession.local_data_plane_udp_port}`;

    connectedServerEndpointElement.textContent =
      `${activeSession.server_host}:${activeSession.server_control_plane_port}`;
    controlPlanePortElement.textContent = `TCP ${activeSession.server_control_plane_port}`;
    serverUdpPortElement.textContent = `UDP ${activeSession.server_data_plane_udp_port}`;
    metricSessionIdElement.textContent = `#${activeSession.session_id}`;
    metricLocalUdpElement.textContent =
      `${activeSession.local_ip_address}:${activeSession.local_data_plane_udp_port}`;

    renderOnlineUsersList();
  }

  function applyStateSnapshot(snapshotPayload) {
    if (!snapshotPayload || typeof snapshotPayload !== "object") {
      return;
    }
    prefillServerAddressFromDefaults(snapshotPayload.defaults);
    workspaceState.isConnected = Boolean(snapshotPayload.is_connected);
    workspaceState.isEncrypted = Boolean(snapshotPayload.is_encrypted);
    workspaceState.session = snapshotPayload.session || null;
    if (Array.isArray(snapshotPayload.online_users)) {
      workspaceState.onlineUsers = snapshotPayload.online_users;
    }
    renderWorkspaceView();
  }

  function connectSseEventStream() {
    const eventSource = new EventSource("/api/events");

    eventSource.onopen = () => {
      sseStatusPillElement.textContent = "Live";
      sseStatusPillElement.classList.remove("live-status-pill-reconnecting");
      authBridgeStatusElement.textContent = `UI Bridge · ${window.location.host}`;
    };

    eventSource.onerror = () => {
      sseStatusPillElement.textContent = "Reconnecting";
      sseStatusPillElement.classList.add("live-status-pill-reconnecting");
    };

    eventSource.addEventListener("state_snapshot", (streamEvent) => {
      const snapshotPayload = JSON.parse(streamEvent.data);
      applyStateSnapshot(snapshotPayload);
    });

    eventSource.addEventListener("session_connected", (streamEvent) => {
      const connectedPayload = JSON.parse(streamEvent.data);
      showAuthErrorMessage("");
      showAuthNoticeMessage("");
      workspaceState.isConnected = Boolean(connectedPayload.is_connected);
      workspaceState.isEncrypted = Boolean(connectedPayload.is_encrypted);
      workspaceState.session = connectedPayload.session || null;
      renderWorkspaceView();
    });

    eventSource.addEventListener("presence_update", (streamEvent) => {
      const presencePayload = JSON.parse(streamEvent.data);
      if (Array.isArray(presencePayload.online_users)) {
        workspaceState.onlineUsers = presencePayload.online_users;
        renderOnlineUsersList();
      }
    });

    eventSource.addEventListener("session_disconnected", (streamEvent) => {
      const disconnectedPayload = JSON.parse(streamEvent.data);
      const wasConnected = workspaceState.isConnected;
      workspaceState.isConnected = false;
      workspaceState.isEncrypted = false;
      workspaceState.session = null;
      workspaceState.onlineUsers = [];
      passwordInputElement.value = "";
      renderWorkspaceView();

      if (wasConnected && disconnectedPayload.reason && disconnectedPayload.reason !== "user_requested") {
        showAuthNoticeMessage("Disconnected from Server. Sign in again when the Server is available.");
      }
    });
  }

  connectFormElement.addEventListener("submit", async (submitEvent) => {
    submitEvent.preventDefault();
    showAuthErrorMessage("");
    showAuthNoticeMessage("");

    const serverAddress = serverAddressInputElement.value.trim();
    const username = usernameInputElement.value.trim();
    const password = passwordInputElement.value;

    if (!serverAddress) {
      showAuthErrorMessage("Enter a Server address in Host:Port format.");
      serverAddressInputElement.focus();
      return;
    }
    if (!username) {
      showAuthErrorMessage("Enter a username (1–32 printable characters).");
      usernameInputElement.focus();
      return;
    }
    if (!password) {
      showAuthErrorMessage("Enter your password.");
      passwordInputElement.focus();
      return;
    }

    connectButtonElement.disabled = true;
    connectButtonElement.textContent = "Connecting...";

    try {
      const connectResponse = await fetch("/api/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          server_address: serverAddress,
          username,
          password,
        }),
      });
      const responsePayload = await connectResponse.json();
      if (!connectResponse.ok || !responsePayload.ok) {
        showAuthErrorMessage(
          responsePayload.message || "Unable to connect to the LanStream Server."
        );
        return;
      }

      passwordInputElement.value = "";
      applyStateSnapshot(responsePayload);
    } catch (_networkError) {
      showAuthErrorMessage("Local UI Bridge is unreachable. Check that the Client process is running.");
    } finally {
      connectButtonElement.disabled = false;
      connectButtonElement.textContent = "Connect & Sign In";
    }
  });

  disconnectButtonElement.addEventListener("click", async () => {
    disconnectButtonElement.disabled = true;
    try {
      const disconnectResponse = await fetch("/api/disconnect", {
        method: "POST",
      });
      const disconnectPayload = await disconnectResponse.json();
      applyStateSnapshot(disconnectPayload);
      showAuthNoticeMessage("Session ended cleanly.");
    } catch (_disconnectError) {
      showAuthErrorMessage("Unable to reach the local UI Bridge to disconnect.");
    } finally {
      disconnectButtonElement.disabled = false;
    }
  });

  connectSseEventStream();
})();
