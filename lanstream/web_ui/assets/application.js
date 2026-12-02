// LanStream vanilla JavaScript workspace controller driven by the local raw-socket UI Bridge.
"use strict";

(function initializeLanStreamWorkspace() {
  const authViewElement = document.getElementById("auth-view");
  const workspaceViewElement = document.getElementById("workspace-view");
  const connectFormElement = document.getElementById("connect-form");
  const serverAddressInputElement = document.getElementById("server-address-input");
  const discoverServersButtonElement = document.getElementById("discover-servers-button");
  const discoverServersButtonLabelElement = document.getElementById(
    "discover-servers-button-label"
  );
  const discoveryStatusMessageElement = document.getElementById("discovery-status-message");
  const discoveredServersListElement = document.getElementById("discovered-servers-list");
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

  const globalRoomThreadButtonElement = document.getElementById("global-room-thread-button");
  const globalRoomUnreadBadgeElement = document.getElementById("global-room-unread-badge");
  const directThreadsCountElement = document.getElementById("direct-threads-count");
  const directThreadsListElement = document.getElementById("direct-threads-list");
  const onlineUsersCountElement = document.getElementById("online-users-count");
  const onlineUsersListElement = document.getElementById("online-users-list");
  const disconnectButtonElement = document.getElementById("disconnect-button");

  const activeThreadTitleElement = document.getElementById("active-thread-title");
  const activeStreamPillElement = document.getElementById("active-stream-pill");
  const connectedServerEndpointElement = document.getElementById("connected-server-endpoint");
  const controlPlanePortElement = document.getElementById("control-plane-port-value");
  const serverUdpPortElement = document.getElementById("server-udp-port-value");
  const metricSessionIdElement = document.getElementById("metric-session-id");
  const metricLocalUdpElement = document.getElementById("metric-local-udp");
  const metricOnlineCountElement = document.getElementById("metric-online-count");
  const offlineReconnectBannerElement = document.getElementById("offline-reconnect-banner");
  const offlineOutboxSummaryElement = document.getElementById("offline-outbox-summary");
  const reconnectButtonElement = document.getElementById("reconnect-button");

  const conversationFeedElement = document.getElementById("conversation-feed");
  const fileDropOverlayElement = document.getElementById("file-drop-overlay");
  const messageListElement = document.getElementById("message-list");
  const composerErrorBannerElement = document.getElementById("composer-error-banner");
  const messageComposerFormElement = document.getElementById("message-composer-form");
  const fileUploadInputElement = document.getElementById("file-upload-input");
  const attachFileButtonElement = document.getElementById("attach-file-button");
  const messageBodyInputElement = document.getElementById("message-body-input");
  const sendMessageButtonElement = document.getElementById("send-message-button");

  const networkInspectorToggleButtonElement = document.getElementById(
    "network-inspector-toggle-button"
  );
  const networkInspectorToggleDotElement = document.getElementById(
    "network-inspector-toggle-dot"
  );
  const networkInspectorToggleMetricElement = document.getElementById(
    "network-inspector-toggle-metric"
  );
  const networkInspectorDrawerElement = document.getElementById(
    "network-inspector-drawer"
  );
  const networkInspectorCloseButtonElement = document.getElementById(
    "network-inspector-close-button"
  );
  const inspectorStreamStatusPillElement = document.getElementById(
    "inspector-stream-status-pill"
  );
  const inspectorSessionIdElement = document.getElementById("inspector-session-id");
  const inspectorControlPlaneStateElement = document.getElementById(
    "inspector-control-plane-state"
  );
  const inspectorControlPlaneEndpointElement = document.getElementById(
    "inspector-control-plane-endpoint"
  );
  const inspectorLocalTcpEndpointElement = document.getElementById(
    "inspector-local-tcp-endpoint"
  );
  const inspectorLocalUdpEndpointElement = document.getElementById(
    "inspector-local-udp-endpoint"
  );
  const inspectorServerUdpEndpointElement = document.getElementById(
    "inspector-server-udp-endpoint"
  );
  const inspectorHeartbeatSummaryElement = document.getElementById(
    "inspector-heartbeat-summary"
  );
  const inspectorCubicPhaseElement = document.getElementById("inspector-cubic-phase");
  const inspectorCongestionWindowElement = document.getElementById("inspector-cubic-cwnd");
  const inspectorCubicBarFillElement = document.getElementById("inspector-cubic-bar-fill");
  const inspectorCubicSparklinePathElement = document.getElementById(
    "inspector-cubic-sparkline-path"
  );
  const inspectorCubicSparklineAreaElement = document.getElementById(
    "inspector-cubic-sparkline-area"
  );
  const inspectorCubicSparklineRangeElement = document.getElementById(
    "inspector-cubic-sparkline-range"
  );
  const inspectorSmoothedRoundTripTimeElement = document.getElementById(
    "inspector-smoothed-rtt"
  );
  const inspectorRetransmissionTimeoutElement = document.getElementById("inspector-rto-ms");
  const inspectorSackRetransmitsElement = document.getElementById(
    "inspector-sack-retransmits"
  );
  const inspectorRetransmitBreakdownElement = document.getElementById(
    "inspector-retransmit-breakdown"
  );
  const inspectorInFlightPacketsElement = document.getElementById(
    "inspector-in-flight-packets"
  );
  const inspectorOutboxSummaryElement = document.getElementById("inspector-outbox-summary");
  const inspectorActiveStreamsCountElement = document.getElementById(
    "inspector-active-streams-count"
  );
  const inspectorActiveStreamsListElement = document.getElementById(
    "inspector-active-streams-list"
  );
  const inspectorEncryptionBadgeElement = document.getElementById(
    "inspector-encryption-badge"
  );
  const inspectorCipherSuiteElement = document.getElementById("inspector-cipher-suite");
  const inspectorKeyFingerprintElement = document.getElementById(
    "inspector-key-fingerprint"
  );
  const inspectorCapturedTimestampElement = document.getElementById(
    "inspector-captured-timestamp"
  );

  const MAXIMUM_SPARKLINE_SAMPLE_COUNT = 32;
  const MAXIMUM_CUBIC_WINDOW_PACKETS = 256;

  const AVATAR_COLOR_PALETTE = [
    { background: "#dbeafe", border: "#bfdbfe", foreground: "#1e40af" },
    { background: "#d1fae5", border: "#a7f3d0", foreground: "#065f46" },
    { background: "#fef3c7", border: "#fde68a", foreground: "#92400e" },
    { background: "#ede9fe", border: "#ddd6fe", foreground: "#5b21b6" },
    { background: "#fce7f3", border: "#fbcfe8", foreground: "#9d174d" },
    { background: "#e0f2fe", border: "#bae6fd", foreground: "#075985" },
  ];

  const DELIVERY_STATE_LABELS = {
    queued: "Queued — waiting for server",
    sending: "Sending",
    delivered: "Delivered",
  };

  const DELIVERY_STATE_PRIORITY = {
    queued: 0,
    sending: 1,
    delivered: 2,
  };

  const workspaceState = {
    isConnected: false,
    isEncrypted: false,
    isServerUnreachable: false,
    session: null,
    offlineSession: null,
    offlineOutboxCount: 0,
    onlineUsers: [],
    globalRoomMessages: [],
    directMessagesByUsername: {},
    fileCardsById: {},
    fileCardOrder: [],
    knownDirectUsernames: [],
    activeThread: {
      scope: "global",
      otherUsername: null,
    },
    unreadCounts: {
      global: 0,
      direct: {},
    },
    hasPrefilledServerAddress: false,
    isDiscoveringServers: false,
    isUploadingFile: false,
    isReconnecting: false,
    dragEnterDepthCount: 0,
    isNetworkInspectorOpen: false,
    networkTelemetry: null,
    cubicWindowHistory: [],
  };

  function getActiveOrOfflineSession() {
    return workspaceState.session || workspaceState.offlineSession || null;
  }

  function getActiveOrOfflineUsername() {
    const activeSessionContext = getActiveOrOfflineSession();
    return activeSessionContext ? activeSessionContext.username : null;
  }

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

  function formatMessageTimestamp(isoTimestampText) {
    if (!isoTimestampText) {
      return "";
    }
    const parsedDate = new Date(isoTimestampText);
    if (Number.isNaN(parsedDate.getTime())) {
      return String(isoTimestampText);
    }
    return parsedDate.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatByteSize(byteCountValue) {
    const safeBytes = Math.max(0, Number(byteCountValue) || 0);
    if (safeBytes < 1024) {
      return `${safeBytes} B`;
    }
    if (safeBytes < 1024 * 1024) {
      return `${(safeBytes / 1024).toFixed(1)} KB`;
    }
    return `${(safeBytes / (1024 * 1024)).toFixed(2)} MB`;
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

  function showComposerErrorMessage(errorMessage) {
    if (!errorMessage) {
      composerErrorBannerElement.hidden = true;
      composerErrorBannerElement.textContent = "";
      return;
    }
    composerErrorBannerElement.textContent = errorMessage;
    composerErrorBannerElement.hidden = false;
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

  function setDiscoveryStatusMessage(statusText, statusTone) {
    discoveryStatusMessageElement.classList.remove(
      "discovery-status-found",
      "discovery-status-empty"
    );
    if (!statusText) {
      discoveryStatusMessageElement.hidden = true;
      discoveryStatusMessageElement.textContent = "";
      return;
    }
    if (statusTone === "found") {
      discoveryStatusMessageElement.classList.add("discovery-status-found");
    } else if (statusTone === "empty") {
      discoveryStatusMessageElement.classList.add("discovery-status-empty");
    }
    discoveryStatusMessageElement.textContent = statusText;
    discoveryStatusMessageElement.hidden = false;
  }

  function renderDiscoveredServersList(discoveredServers) {
    discoveredServersListElement.textContent = "";
    if (!Array.isArray(discoveredServers) || discoveredServers.length === 0) {
      discoveredServersListElement.hidden = true;
      return;
    }

    discoveredServers.forEach((discoveredServer) => {
      const listItemElement = document.createElement("li");
      const serverButtonElement = document.createElement("button");
      serverButtonElement.type = "button";
      serverButtonElement.className = "discovered-server-button";

      const identityColumnElement = document.createElement("span");
      const serverNameElement = document.createElement("div");
      serverNameElement.className = "discovered-server-name";
      serverNameElement.textContent = discoveredServer.server_name || "LanStream Server";

      const endpointAddressElement = document.createElement("div");
      endpointAddressElement.className = "discovered-server-endpoint mono-text";
      endpointAddressElement.textContent = discoveredServer.server_address;

      identityColumnElement.appendChild(serverNameElement);
      identityColumnElement.appendChild(endpointAddressElement);

      const portsLabelElement = document.createElement("span");
      portsLabelElement.className = "discovered-server-ports mono-text";
      portsLabelElement.textContent = `UDP ${discoveredServer.data_plane_port}`;

      serverButtonElement.appendChild(identityColumnElement);
      serverButtonElement.appendChild(portsLabelElement);
      serverButtonElement.addEventListener("click", () => {
        serverAddressInputElement.value = discoveredServer.server_address;
        workspaceState.hasPrefilledServerAddress = true;
        setDiscoveryStatusMessage(
          `Selected ${discoveredServer.server_name || "LanStream Server"} (${discoveredServer.server_address}).`,
          "found"
        );
        usernameInputElement.focus();
      });

      listItemElement.appendChild(serverButtonElement);
      discoveredServersListElement.appendChild(listItemElement);
    });

    discoveredServersListElement.hidden = false;
  }

  async function runLanServerDiscovery() {
    if (workspaceState.isDiscoveringServers) {
      return;
    }
    workspaceState.isDiscoveringServers = true;
    showAuthErrorMessage("");
    discoverServersButtonElement.disabled = true;
    discoverServersButtonElement.classList.add("is-discovering");
    discoverServersButtonLabelElement.textContent = "Scanning...";
    renderDiscoveredServersList([]);
    setDiscoveryStatusMessage("Searching LAN for LanStream Servers...", "neutral");

    try {
      const discoveryResponse = await fetch("/api/discover", {
        method: "POST",
      });
      const discoveryPayload = await discoveryResponse.json();
      if (!discoveryResponse.ok || !discoveryPayload.ok) {
        setDiscoveryStatusMessage("", "neutral");
        showAuthErrorMessage(
          discoveryPayload.message || "Unable to complete LAN Server Discovery."
        );
        return;
      }

      const discoveredServers = Array.isArray(discoveryPayload.discovered_servers)
        ? discoveryPayload.discovered_servers
        : [];
      if (discoveredServers.length === 0) {
        renderDiscoveredServersList([]);
        setDiscoveryStatusMessage(
          "No LanStream Server found on the LAN. Enter Host:Port manually.",
          "empty"
        );
        return;
      }

      const primaryDiscoveredServer = discoveredServers[0];
      serverAddressInputElement.value = primaryDiscoveredServer.server_address;
      workspaceState.hasPrefilledServerAddress = true;
      renderDiscoveredServersList(discoveredServers);

      if (discoveredServers.length === 1) {
        setDiscoveryStatusMessage(
          `Found ${primaryDiscoveredServer.server_name || "LanStream Server"} at ${primaryDiscoveredServer.server_address}.`,
          "found"
        );
      } else {
        setDiscoveryStatusMessage(
          `Found ${discoveredServers.length} LanStream Servers on the LAN. Auto-filled ${primaryDiscoveredServer.server_address}.`,
          "found"
        );
      }
    } catch (_discoveryError) {
      setDiscoveryStatusMessage("", "neutral");
      showAuthErrorMessage(
        "Local UI Bridge is unreachable. Check that the Client process is running."
      );
    } finally {
      workspaceState.isDiscoveringServers = false;
      discoverServersButtonElement.disabled = false;
      discoverServersButtonElement.classList.remove("is-discovering");
      discoverServersButtonLabelElement.textContent = "Scan LAN";
    }
  }

  function ensureDirectUsernameRegistered(otherUsername) {
    if (!otherUsername) {
      return;
    }
    const activeUsername = getActiveOrOfflineUsername();
    if (otherUsername === activeUsername) {
      return;
    }
    if (!workspaceState.knownDirectUsernames.includes(otherUsername)) {
      workspaceState.knownDirectUsernames.push(otherUsername);
      workspaceState.knownDirectUsernames.sort((leftName, rightName) =>
        leftName.localeCompare(rightName, undefined, { sensitivity: "base" })
      );
    }
    if (!Array.isArray(workspaceState.directMessagesByUsername[otherUsername])) {
      workspaceState.directMessagesByUsername[otherUsername] = [];
    }
  }

  function selectMonotonicDeliveryState(existingStateValue, incomingStateValue) {
    const existingNormalized = String(existingStateValue || "").toLowerCase();
    const incomingNormalized = String(incomingStateValue || "delivered").toLowerCase();
    const existingPriority =
      existingNormalized in DELIVERY_STATE_PRIORITY
        ? DELIVERY_STATE_PRIORITY[existingNormalized]
        : -1;
    const incomingPriority =
      incomingNormalized in DELIVERY_STATE_PRIORITY
        ? DELIVERY_STATE_PRIORITY[incomingNormalized]
        : 2;
    return existingPriority >= incomingPriority ? existingNormalized : incomingNormalized;
  }

  function upsertMessageInList(targetList, incomingMessage) {
    if (!incomingMessage || !incomingMessage.message_id) {
      return false;
    }
    const existingIndex = targetList.findIndex(
      (existingItem) => existingItem.message_id === incomingMessage.message_id
    );
    if (existingIndex !== -1) {
      const existingRecord = targetList[existingIndex];
      const monotonicDeliveryState = selectMonotonicDeliveryState(
        existingRecord.delivery_state,
        incomingMessage.delivery_state
      );
      targetList[existingIndex] = {
        ...existingRecord,
        ...incomingMessage,
        delivery_state: monotonicDeliveryState,
      };
      return false;
    }
    targetList.push(incomingMessage);
    return true;
  }

  function resolveOtherUsernameForDirectMessage(messageObject) {
    const activeUsername = getActiveOrOfflineUsername();
    if (messageObject.sender_username === activeUsername) {
      return messageObject.recipient_username || null;
    }
    return messageObject.sender_username || null;
  }

  function isThreadCurrentlyActive(scope, otherUsername) {
    if (scope === "global") {
      return workspaceState.activeThread.scope === "global";
    }
    return (
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername === otherUsername
    );
  }

  function selectConversationThread(scope, otherUsername) {
    showComposerErrorMessage("");
    if (scope === "direct" && otherUsername) {
      ensureDirectUsernameRegistered(otherUsername);
      workspaceState.activeThread = {
        scope: "direct",
        otherUsername,
      };
      workspaceState.unreadCounts.direct[otherUsername] = 0;
    } else {
      workspaceState.activeThread = {
        scope: "global",
        otherUsername: null,
      };
      workspaceState.unreadCounts.global = 0;
    }
    renderThreadNavigation();
    renderOnlineUsersList();
    renderActiveThreadHeaderAndComposer();
    renderConversationMessages(true);
    messageBodyInputElement.focus();
  }

  function resetChatWorkspaceState() {
    workspaceState.globalRoomMessages = [];
    workspaceState.directMessagesByUsername = {};
    workspaceState.fileCardsById = {};
    workspaceState.fileCardOrder = [];
    workspaceState.knownDirectUsernames = [];
    workspaceState.activeThread = { scope: "global", otherUsername: null };
    workspaceState.unreadCounts = { global: 0, direct: {} };
    workspaceState.dragEnterDepthCount = 0;
    fileDropOverlayElement.hidden = true;
    showComposerErrorMessage("");
  }

  function upsertFileCardRecord(incomingCard) {
    if (!incomingCard || !incomingCard.file_id) {
      return false;
    }
    const fileId = String(incomingCard.file_id);
    const hadExisting = Boolean(workspaceState.fileCardsById[fileId]);
    const previousRecord = workspaceState.fileCardsById[fileId] || {};
    workspaceState.fileCardsById[fileId] = {
      ...previousRecord,
      ...incomingCard,
    };
    if (!hadExisting) {
      workspaceState.fileCardOrder.push(fileId);
    }
    if (incomingCard.scope === "direct") {
      const otherUsername = resolveOtherUsernameForDirectMessage(incomingCard);
      if (otherUsername) {
        ensureDirectUsernameRegistered(otherUsername);
      }
    }
    return !hadExisting;
  }

  function applyFileCardsHistory(fileCardsList) {
    if (!Array.isArray(fileCardsList)) {
      return;
    }
    fileCardsList.forEach((fileCardEntry) => {
      upsertFileCardRecord(fileCardEntry);
    });
  }

  function applyConversationHistory(globalMessages, directMessagesMap) {
    if (Array.isArray(globalMessages)) {
      const mergedGlobal = [];
      globalMessages.forEach((historicalMessage) => {
        upsertMessageInList(mergedGlobal, historicalMessage);
      });
      workspaceState.globalRoomMessages.forEach((existingMessage) => {
        upsertMessageInList(mergedGlobal, existingMessage);
      });
      workspaceState.globalRoomMessages = mergedGlobal;
    }

    if (directMessagesMap && typeof directMessagesMap === "object") {
      Object.entries(directMessagesMap).forEach(([otherUsername, threadMessages]) => {
        if (!Array.isArray(threadMessages)) {
          return;
        }
        ensureDirectUsernameRegistered(otherUsername);
        const mergedUserMessages = [];
        threadMessages.forEach((historicalDirectMessage) => {
          upsertMessageInList(mergedUserMessages, historicalDirectMessage);
        });
        (workspaceState.directMessagesByUsername[otherUsername] || []).forEach(
          (existingDirectMessage) => {
            upsertMessageInList(mergedUserMessages, existingDirectMessage);
          }
        );
        workspaceState.directMessagesByUsername[otherUsername] = mergedUserMessages;
      });
    }
  }

  function updateUnreadBadgeElement(badgeElement, unreadCount) {
    if (!unreadCount || unreadCount <= 0) {
      badgeElement.hidden = true;
      badgeElement.textContent = "0";
      return;
    }
    badgeElement.textContent = unreadCount > 99 ? "99+" : String(unreadCount);
    badgeElement.hidden = false;
  }

  function renderThreadNavigation() {
    const isGlobalActive = workspaceState.activeThread.scope === "global";
    globalRoomThreadButtonElement.classList.toggle("thread-item-active", isGlobalActive);
    updateUnreadBadgeElement(globalRoomUnreadBadgeElement, workspaceState.unreadCounts.global);

    const onlineUsernameSet = new Set(
      workspaceState.onlineUsers.map((entry) => entry.username)
    );
    const directUsernames = workspaceState.knownDirectUsernames;
    directThreadsCountElement.textContent = String(directUsernames.length);
    directThreadsListElement.textContent = "";

    if (!directUsernames.length) {
      const emptyHintElement = document.createElement("li");
      emptyHintElement.className = "direct-threads-empty";
      emptyHintElement.textContent = "Click an online User below to message privately.";
      directThreadsListElement.appendChild(emptyHintElement);
      return;
    }

    directUsernames.forEach((otherUsername) => {
      const listItemElement = document.createElement("li");
      const threadButtonElement = document.createElement("button");
      threadButtonElement.type = "button";
      threadButtonElement.className = "thread-item";
      if (isThreadCurrentlyActive("direct", otherUsername)) {
        threadButtonElement.classList.add("thread-item-active");
      }

      const avatarWrapperElement = document.createElement("span");
      avatarWrapperElement.className = "avatar-wrapper";

      const avatarElement = document.createElement("span");
      avatarElement.className = "user-avatar user-avatar-small";
      const avatarColors = selectAvatarColors(otherUsername);
      avatarElement.style.backgroundColor = avatarColors.background;
      avatarElement.style.borderColor = avatarColors.border;
      avatarElement.style.color = avatarColors.foreground;
      avatarElement.textContent = computeUserInitials(otherUsername);

      const statusDotElement = document.createElement("span");
      statusDotElement.className = "online-status-dot";
      if (!onlineUsernameSet.has(otherUsername)) {
        statusDotElement.classList.add("offline-status-dot");
      }
      avatarWrapperElement.appendChild(avatarElement);
      avatarWrapperElement.appendChild(statusDotElement);

      const metaElement = document.createElement("span");
      metaElement.className = "thread-item-meta";

      const nameElement = document.createElement("span");
      nameElement.className = "thread-item-name";
      nameElement.textContent = `@${otherUsername}`;

      const captionElement = document.createElement("span");
      captionElement.className = "thread-stream-caption mono-text";
      captionElement.textContent = onlineUsernameSet.has(otherUsername)
        ? "UDP Stream 1 · Online"
        : "UDP Stream 1 · Offline";

      metaElement.appendChild(nameElement);
      metaElement.appendChild(captionElement);

      const unreadBadgeElement = document.createElement("span");
      unreadBadgeElement.className = "unread-badge mono-text";
      updateUnreadBadgeElement(
        unreadBadgeElement,
        workspaceState.unreadCounts.direct[otherUsername] || 0
      );

      threadButtonElement.appendChild(avatarWrapperElement);
      threadButtonElement.appendChild(metaElement);
      threadButtonElement.appendChild(unreadBadgeElement);
      threadButtonElement.addEventListener("click", () => {
        selectConversationThread("direct", otherUsername);
      });

      listItemElement.appendChild(threadButtonElement);
      directThreadsListElement.appendChild(listItemElement);
    });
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
      const isCurrentUser = presenceEntry.username === activeUsername;
      const listItemElement = document.createElement("li");
      listItemElement.className = "online-user-row";

      if (!isCurrentUser) {
        listItemElement.classList.add("online-user-row-interactive");
        listItemElement.setAttribute("role", "button");
        listItemElement.setAttribute("tabindex", "0");
        listItemElement.title = `Open @${presenceEntry.username} Direct Message thread`;
        if (isThreadCurrentlyActive("direct", presenceEntry.username)) {
          listItemElement.classList.add("online-user-row-active");
        }
        listItemElement.addEventListener("click", () => {
          selectConversationThread("direct", presenceEntry.username);
        });
        listItemElement.addEventListener("keydown", (keyboardEvent) => {
          if (keyboardEvent.key === "Enter" || keyboardEvent.key === " ") {
            keyboardEvent.preventDefault();
            selectConversationThread("direct", presenceEntry.username);
          }
        });
      }

      const avatarWrapperElement = document.createElement("div");
      avatarWrapperElement.className = "avatar-wrapper";

      const avatarCircleElement = document.createElement("div");
      avatarCircleElement.className = "user-avatar";
      avatarCircleElement.setAttribute("aria-hidden", "true");
      avatarCircleElement.textContent = computeUserInitials(presenceEntry.username);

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

      if (!isCurrentUser) {
        const userUnreadBadgeElement = document.createElement("span");
        userUnreadBadgeElement.className = "unread-badge mono-text";
        updateUnreadBadgeElement(
          userUnreadBadgeElement,
          workspaceState.unreadCounts.direct[presenceEntry.username] || 0
        );
        listItemElement.appendChild(userUnreadBadgeElement);
      }

      onlineUsersListElement.appendChild(listItemElement);
    });
  }

  function renderActiveThreadHeaderAndComposer() {
    if (
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername
    ) {
      const otherUsername = workspaceState.activeThread.otherUsername;
      activeThreadTitleElement.textContent = `@${otherUsername}`;
      activeStreamPillElement.textContent = "Stream 1 · Direct";
      messageBodyInputElement.placeholder =
        `Message @${otherUsername} privately on UDP Stream 1...`;
    } else {
      activeThreadTitleElement.textContent = "# Global Room";
      activeStreamPillElement.textContent = "Stream 0 · Broadcast";
      messageBodyInputElement.placeholder =
        "Message # Global Room on UDP Stream 0...";
    }
  }

  function buildDeliveryStateBadge(deliveryStateValue) {
    const normalizedState = String(deliveryStateValue || "delivered").toLowerCase();
    const badgeElement = document.createElement("span");
    badgeElement.className = `delivery-state-badge delivery-state-${normalizedState}`;
    badgeElement.textContent = DELIVERY_STATE_LABELS[normalizedState] || "Delivered";
    return badgeElement;
  }

  function doesFileCardMatchActiveThread(fileCardRecord) {
    if (!fileCardRecord) {
      return false;
    }
    if (
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername
    ) {
      if (fileCardRecord.scope !== "direct") {
        return false;
      }
      const otherUsername = resolveOtherUsernameForDirectMessage(fileCardRecord);
      return otherUsername === workspaceState.activeThread.otherUsername;
    }
    return fileCardRecord.scope === "global";
  }

  function populateFileCardInnerContent(cardContainerElement, fileCardRecord) {
    cardContainerElement.textContent = "";

    const activeUsername = getActiveOrOfflineUsername();
    const isSelfSender = fileCardRecord.sender_username === activeUsername;
    const transferState = String(fileCardRecord.transfer_state || "available");
    const totalBytes = Math.max(0, Number(fileCardRecord.file_size_bytes) || 0);
    const transferredBytes = Math.max(0, Number(fileCardRecord.transferred_bytes) || 0);
    const totalChunks = Math.max(0, Number(fileCardRecord.total_chunk_count) || 0);
    const transferredChunks = Math.max(0, Number(fileCardRecord.transferred_chunk_count) || 0);
    const percentageValue = Math.min(
      100,
      Math.max(0, Number(fileCardRecord.progress_percentage) || 0)
    );
    const speedMegabytesPerSecond = Math.max(
      0,
      Number(fileCardRecord.transfer_speed_megabytes_per_second) || 0
    );
    const chunkLabelText =
      fileCardRecord.chunk_progress_label ||
      `chunk ${transferredChunks} / ${totalChunks}`;

    const headerRowElement = document.createElement("div");
    headerRowElement.className = "message-header-row";

    const senderElement = document.createElement("span");
    senderElement.className = "message-sender";
    senderElement.textContent = isSelfSender
      ? `${fileCardRecord.sender_username} (You)`
      : fileCardRecord.sender_username;

    const timestampElement = document.createElement("time");
    timestampElement.className = "message-timestamp mono-text";
    timestampElement.dateTime = String(fileCardRecord.uploaded_at_iso || "");
    timestampElement.textContent = formatMessageTimestamp(fileCardRecord.uploaded_at_iso);

    const streamTagElement = document.createElement("span");
    streamTagElement.className = "file-card-stream-pill mono-text";
    streamTagElement.textContent = fileCardRecord.stream_id
      ? `UDP Stream ${fileCardRecord.stream_id}`
      : "On-Demand File Card";

    headerRowElement.appendChild(senderElement);
    headerRowElement.appendChild(timestampElement);
    headerRowElement.appendChild(streamTagElement);

    const topRowElement = document.createElement("div");
    topRowElement.className = "file-card-top-row";

    const fileIconBadgeElement = document.createElement("span");
    fileIconBadgeElement.className = "file-card-icon-badge";
    if (fileCardRecord.is_sha256_verified) {
      fileIconBadgeElement.classList.add("file-card-icon-badge-verified");
    } else if (transferState === "interrupted") {
      fileIconBadgeElement.classList.add("file-card-icon-badge-interrupted");
    }
    fileIconBadgeElement.setAttribute("aria-hidden", "true");
    const svgNamespace = "http://www.w3.org/2000/svg";
    const documentSvgElement = document.createElementNS(svgNamespace, "svg");
    documentSvgElement.setAttribute("width", "17");
    documentSvgElement.setAttribute("height", "17");
    documentSvgElement.setAttribute("viewBox", "0 0 24 24");
    documentSvgElement.setAttribute("fill", "none");
    documentSvgElement.setAttribute("stroke", "currentColor");
    documentSvgElement.setAttribute("stroke-width", "2.1");
    documentSvgElement.setAttribute("stroke-linecap", "round");
    documentSvgElement.setAttribute("stroke-linejoin", "round");
    const documentPathElement = document.createElementNS(svgNamespace, "path");
    documentPathElement.setAttribute(
      "d",
      "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"
    );
    const foldPolylineElement = document.createElementNS(svgNamespace, "polyline");
    foldPolylineElement.setAttribute("points", "14 2 14 8 20 8");
    documentSvgElement.appendChild(documentPathElement);
    documentSvgElement.appendChild(foldPolylineElement);
    fileIconBadgeElement.appendChild(documentSvgElement);

    const titleGroupElement = document.createElement("div");
    titleGroupElement.className = "file-card-title-group";

    const filenameElement = document.createElement("div");
    filenameElement.className = "file-card-filename";
    filenameElement.textContent = String(fileCardRecord.filename || "file");

    const metaLineElement = document.createElement("div");
    metaLineElement.className = "file-card-meta-line mono-text";
    metaLineElement.textContent = `${formatByteSize(totalBytes)} · ${totalChunks} chunks`;

    titleGroupElement.appendChild(filenameElement);
    titleGroupElement.appendChild(metaLineElement);
    topRowElement.appendChild(fileIconBadgeElement);
    topRowElement.appendChild(titleGroupElement);

    const digestRowElement = document.createElement("div");
    digestRowElement.className = "file-card-digest-row mono-text";
    const digestCaptionElement = document.createElement("span");
    digestCaptionElement.textContent = "SHA-256";
    const digestCodeElement = document.createElement("code");
    digestCodeElement.className = "file-card-digest-code";
    digestCodeElement.title = String(fileCardRecord.sha256_hex_digest || "");
    digestCodeElement.textContent = String(fileCardRecord.sha256_hex_digest || "");
    digestRowElement.appendChild(digestCaptionElement);
    digestRowElement.appendChild(digestCodeElement);

    cardContainerElement.appendChild(headerRowElement);
    cardContainerElement.appendChild(topRowElement);
    cardContainerElement.appendChild(digestRowElement);

    const shouldShowProgress =
      transferState === "uploading" ||
      transferState === "downloading" ||
      transferState === "verified" ||
      transferredChunks > 0 ||
      Boolean(fileCardRecord.transfer_direction);

    if (shouldShowProgress) {
      const progressSectionElement = document.createElement("div");
      progressSectionElement.className = "file-card-progress-section";

      const progressTrackElement = document.createElement("div");
      progressTrackElement.className = "file-card-progress-track";
      progressTrackElement.setAttribute("role", "progressbar");
      progressTrackElement.setAttribute("aria-valuemin", "0");
      progressTrackElement.setAttribute("aria-valuemax", "100");
      progressTrackElement.setAttribute("aria-valuenow", String(Math.round(percentageValue)));

      const progressBarElement = document.createElement("div");
      progressBarElement.className = fileCardRecord.is_sha256_verified
        ? "file-card-progress-bar file-card-progress-bar-verified"
        : "file-card-progress-bar";
      progressBarElement.style.width = `${percentageValue}%`;
      progressTrackElement.appendChild(progressBarElement);

      const metricsRowElement = document.createElement("div");
      metricsRowElement.className = "file-card-metrics-row mono-text";

      const sizeAndPercentSpan = document.createElement("span");
      sizeAndPercentSpan.textContent =
        `${percentageValue.toFixed(1)}% · ${formatByteSize(transferredBytes)} / ${formatByteSize(totalBytes)}`;

      const speedAndChunksSpan = document.createElement("span");
      speedAndChunksSpan.textContent =
        `${speedMegabytesPerSecond.toFixed(2)} MB/s · ${chunkLabelText}`;

      metricsRowElement.appendChild(sizeAndPercentSpan);
      metricsRowElement.appendChild(speedAndChunksSpan);

      progressSectionElement.appendChild(progressTrackElement);
      progressSectionElement.appendChild(metricsRowElement);
      cardContainerElement.appendChild(progressSectionElement);
    }

    const actionsRowElement = document.createElement("div");
    actionsRowElement.className = "file-card-actions-row";

    const statusGroupElement = document.createElement("div");
    if (fileCardRecord.is_sha256_verified) {
      const verifiedBadgeElement = document.createElement("span");
      verifiedBadgeElement.className = "file-card-verified-badge";
      verifiedBadgeElement.textContent = "SHA-256 Verified";
      statusGroupElement.appendChild(verifiedBadgeElement);
    } else if (transferState === "interrupted") {
      const interruptedBadgeElement = document.createElement("span");
      interruptedBadgeElement.className = "file-card-interrupted-badge";
      interruptedBadgeElement.textContent = "Interrupted";
      statusGroupElement.appendChild(interruptedBadgeElement);
    } else {
      const statusCaptionElement = document.createElement("span");
      statusCaptionElement.className = "file-card-status-caption";
      if (transferState === "uploading") {
        statusCaptionElement.textContent = "Streaming upload to Server Storage...";
      } else if (transferState === "downloading") {
        statusCaptionElement.textContent = "Streaming 1-to-1 UDP download...";
      } else {
        statusCaptionElement.textContent = "Stored in Server Storage · On-demand pull";
      }
      statusGroupElement.appendChild(statusCaptionElement);
    }

    actionsRowElement.appendChild(statusGroupElement);

    if (fileCardRecord.is_sha256_verified) {
      const resolvedDownloadUrl =
        fileCardRecord.download_url ||
        `/api/downloads/${encodeURIComponent(String(fileCardRecord.file_id || ""))}`;
      const browserSaveLinkElement = document.createElement("a");
      browserSaveLinkElement.className = "file-card-browser-save-button";
      browserSaveLinkElement.href = String(resolvedDownloadUrl);
      browserSaveLinkElement.download = String(fileCardRecord.filename || "download");
      browserSaveLinkElement.textContent = "Save Verified File";
      actionsRowElement.appendChild(browserSaveLinkElement);
    } else if (
      transferState !== "uploading" &&
      !(transferState === "interrupted" && fileCardRecord.transfer_direction === "upload")
    ) {
      const downloadButtonElement = document.createElement("button");
      downloadButtonElement.type = "button";
      downloadButtonElement.className = "file-card-download-button";
      downloadButtonElement.disabled =
        transferState === "downloading" || !workspaceState.isConnected;
      downloadButtonElement.textContent =
        transferState === "downloading" ? "Downloading..." : "Download";
      downloadButtonElement.addEventListener("click", async () => {
        await requestOnDemandFileDownload(String(fileCardRecord.file_id));
      });
      actionsRowElement.appendChild(downloadButtonElement);
    }

    cardContainerElement.appendChild(actionsRowElement);
  }

  function buildFileCardRowElement(fileCardRecord) {
    const activeUsername = getActiveOrOfflineUsername();
    const isSelfSender = fileCardRecord.sender_username === activeUsername;
    const rowElement = document.createElement("article");
    rowElement.className = isSelfSender ? "message-row message-row-self" : "message-row";
    rowElement.dataset.fileId = String(fileCardRecord.file_id || "");

    const avatarElement = document.createElement("div");
    avatarElement.className = "user-avatar user-avatar-small";
    avatarElement.setAttribute("aria-hidden", "true");
    avatarElement.textContent = computeUserInitials(fileCardRecord.sender_username);
    if (isSelfSender) {
      avatarElement.classList.add("user-avatar-self");
    } else {
      const avatarColors = selectAvatarColors(fileCardRecord.sender_username);
      avatarElement.style.backgroundColor = avatarColors.background;
      avatarElement.style.borderColor = avatarColors.border;
      avatarElement.style.color = avatarColors.foreground;
    }

    const cardElement = document.createElement("div");
    cardElement.className = "file-card";
    populateFileCardInnerContent(cardElement, fileCardRecord);

    rowElement.appendChild(avatarElement);
    rowElement.appendChild(cardElement);
    return rowElement;
  }

  function updateRenderedFileCardInPlace(fileCardRecord) {
    if (!fileCardRecord || !fileCardRecord.file_id) {
      return false;
    }
    const matchingRow = messageListElement.querySelector(
      `[data-file-id="${CSS.escape(String(fileCardRecord.file_id))}"]`
    );
    if (!matchingRow) {
      return false;
    }
    const cardContainerElement = matchingRow.querySelector(".file-card");
    if (!cardContainerElement) {
      return false;
    }
    populateFileCardInnerContent(cardContainerElement, fileCardRecord);
    return true;
  }

  function renderConversationMessages(shouldScrollToBottom) {
    const activeUsername = getActiveOrOfflineUsername();
    const activeMessages =
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername
        ? workspaceState.directMessagesByUsername[
            workspaceState.activeThread.otherUsername
          ] || []
        : workspaceState.globalRoomMessages;

    const activeFileCards = workspaceState.fileCardOrder
      .map((fileId) => workspaceState.fileCardsById[fileId])
      .filter((fileCardRecord) => doesFileCardMatchActiveThread(fileCardRecord));

    messageListElement.textContent = "";

    if (!activeMessages.length && !activeFileCards.length) {
      const emptyCardElement = document.createElement("div");
      emptyCardElement.className = "conversation-empty-state";

      const titleElement = document.createElement("h3");
      titleElement.className = "empty-state-title";
      const descriptionElement = document.createElement("p");
      descriptionElement.className = "empty-state-description";

      if (
        workspaceState.activeThread.scope === "direct" &&
        workspaceState.activeThread.otherUsername
      ) {
        titleElement.textContent =
          `Direct Messages with @${workspaceState.activeThread.otherUsername}`;
        descriptionElement.textContent =
          "Messages here are encrypted per Session with AES-256-GCM and routed privately over UDP Stream 1.";
      } else {
        titleElement.textContent = "Welcome to # Global Room";
        descriptionElement.textContent =
          "Broadcast messages travel over reliable multi-stream UDP Stream 0 with 64-bit SACK and CUBIC congestion control.";
      }

      emptyCardElement.appendChild(titleElement);
      emptyCardElement.appendChild(descriptionElement);
      messageListElement.appendChild(emptyCardElement);
      return;
    }

    const combinedEntries = [];
    activeMessages.forEach((messageRecord, indexValue) => {
      combinedEntries.push({
        entryKind: "message",
        isoTimestamp: String(messageRecord.sent_at_iso || ""),
        tieBreakerOrder: indexValue,
        record: messageRecord,
      });
    });
    activeFileCards.forEach((fileCardRecord, indexValue) => {
      combinedEntries.push({
        entryKind: "file_card",
        isoTimestamp: String(fileCardRecord.uploaded_at_iso || ""),
        tieBreakerOrder: activeMessages.length + indexValue,
        record: fileCardRecord,
      });
    });
    combinedEntries.sort((leftEntry, rightEntry) => {
      if (leftEntry.isoTimestamp !== rightEntry.isoTimestamp) {
        return leftEntry.isoTimestamp.localeCompare(rightEntry.isoTimestamp);
      }
      return leftEntry.tieBreakerOrder - rightEntry.tieBreakerOrder;
    });

    combinedEntries.forEach((timelineEntry) => {
      if (timelineEntry.entryKind === "file_card") {
        messageListElement.appendChild(buildFileCardRowElement(timelineEntry.record));
        return;
      }
      const messageRecord = timelineEntry.record;
      const isSelfSender = messageRecord.sender_username === activeUsername;
      const rowElement = document.createElement("article");
      rowElement.className = isSelfSender ? "message-row message-row-self" : "message-row";
      rowElement.dataset.messageId = String(messageRecord.message_id || "");

      const avatarElement = document.createElement("div");
      avatarElement.className = "user-avatar user-avatar-small";
      avatarElement.setAttribute("aria-hidden", "true");
      avatarElement.textContent = computeUserInitials(messageRecord.sender_username);
      if (isSelfSender) {
        avatarElement.classList.add("user-avatar-self");
      } else {
        const avatarColors = selectAvatarColors(messageRecord.sender_username);
        avatarElement.style.backgroundColor = avatarColors.background;
        avatarElement.style.borderColor = avatarColors.border;
        avatarElement.style.color = avatarColors.foreground;
      }

      const bubbleElement = document.createElement("div");
      bubbleElement.className = "message-bubble";

      const headerRowElement = document.createElement("div");
      headerRowElement.className = "message-header-row";

      const senderElement = document.createElement("span");
      senderElement.className = "message-sender";
      senderElement.textContent = isSelfSender
        ? `${messageRecord.sender_username} (You)`
        : messageRecord.sender_username;

      const timestampElement = document.createElement("time");
      timestampElement.className = "message-timestamp mono-text";
      timestampElement.dateTime = String(messageRecord.sent_at_iso || "");
      timestampElement.textContent = formatMessageTimestamp(messageRecord.sent_at_iso);

      headerRowElement.appendChild(senderElement);
      headerRowElement.appendChild(timestampElement);
      headerRowElement.appendChild(buildDeliveryStateBadge(messageRecord.delivery_state));

      const bodyParagraphElement = document.createElement("p");
      bodyParagraphElement.className = "message-body";
      bodyParagraphElement.textContent = String(messageRecord.body || "");

      bubbleElement.appendChild(headerRowElement);
      bubbleElement.appendChild(bodyParagraphElement);

      rowElement.appendChild(avatarElement);
      rowElement.appendChild(bubbleElement);
      messageListElement.appendChild(rowElement);
    });

    if (shouldScrollToBottom) {
      conversationFeedElement.scrollTop = conversationFeedElement.scrollHeight;
    }
  }

  function renderOfflineReconnectBanner() {
    if (!workspaceState.isServerUnreachable) {
      offlineReconnectBannerElement.hidden = true;
      attachFileButtonElement.disabled =
        workspaceState.isUploadingFile || !workspaceState.isConnected;
      return;
    }
    offlineReconnectBannerElement.hidden = false;
    attachFileButtonElement.disabled = true;
    const queuedCount = workspaceState.offlineOutboxCount;
    if (queuedCount > 0) {
      const messageNoun = queuedCount === 1 ? "message" : "messages";
      offlineOutboxSummaryElement.textContent =
        `File uploads are disabled while offline. ${queuedCount} ${messageNoun} queued in Offline Outbox.`;
    } else {
      offlineOutboxSummaryElement.textContent =
        "File uploads are disabled while offline. Text messages will queue in the Offline Outbox.";
    }
    reconnectButtonElement.disabled = workspaceState.isReconnecting;
    reconnectButtonElement.textContent = workspaceState.isReconnecting
      ? "Reconnecting..."
      : "Reconnect";
  }

  function renderWorkspaceView() {
    const displayedSession = getActiveOrOfflineSession();
    if ((!workspaceState.isConnected && !workspaceState.isServerUnreachable) || !displayedSession) {
      workspaceViewElement.hidden = true;
      authViewElement.hidden = false;
      return;
    }

    authViewElement.hidden = true;
    workspaceViewElement.hidden = false;

    sessionFingerprintElement.textContent = displayedSession.session_key_fingerprint || "----";
    currentUserAvatarElement.textContent = computeUserInitials(displayedSession.username);
    currentUserNameElement.textContent = displayedSession.username;
    if (workspaceState.isServerUnreachable) {
      currentUserStatusPillElement.textContent = "Offline";
    } else {
      currentUserStatusPillElement.textContent =
        displayedSession.registration_status === "registered" ? "Registered" : "Signed In";
    }
    currentUserEndpointElement.textContent =
      `${displayedSession.local_ip_address} · UDP ${displayedSession.local_data_plane_udp_port}`;

    connectedServerEndpointElement.textContent =
      `${displayedSession.server_host}:${displayedSession.server_control_plane_port}`;
    controlPlanePortElement.textContent = `TCP ${displayedSession.server_control_plane_port}`;
    serverUdpPortElement.textContent = `UDP ${displayedSession.server_data_plane_udp_port}`;
    metricSessionIdElement.textContent = `#${displayedSession.session_id}`;
    metricLocalUdpElement.textContent =
      `${displayedSession.local_ip_address}:${displayedSession.local_data_plane_udp_port}`;

    renderOfflineReconnectBanner();
    renderActiveThreadHeaderAndComposer();
    renderThreadNavigation();
    renderOnlineUsersList();
    renderConversationMessages(true);
    renderNetworkInspectorTelemetry();
  }

  function setNetworkInspectorOpen(shouldOpen) {
    workspaceState.isNetworkInspectorOpen = Boolean(shouldOpen);
    workspaceViewElement.classList.toggle(
      "workspace-inspector-open",
      workspaceState.isNetworkInspectorOpen
    );
    networkInspectorDrawerElement.classList.toggle(
      "network-inspector-open",
      workspaceState.isNetworkInspectorOpen
    );
    networkInspectorDrawerElement.setAttribute(
      "aria-hidden",
      workspaceState.isNetworkInspectorOpen ? "false" : "true"
    );
    networkInspectorToggleButtonElement.setAttribute(
      "aria-expanded",
      workspaceState.isNetworkInspectorOpen ? "true" : "false"
    );
    try {
      window.sessionStorage.setItem(
        "lanstream_network_inspector_open",
        workspaceState.isNetworkInspectorOpen ? "1" : "0"
      );
    } catch (_storageError) {
      // Ignore restricted browser storage environments.
    }
    if (workspaceState.isNetworkInspectorOpen) {
      renderNetworkInspectorTelemetry();
    }
  }

  function restoreNetworkInspectorDrawerPreference() {
    try {
      const savedPreference = window.sessionStorage.getItem(
        "lanstream_network_inspector_open"
      );
      if (savedPreference === "1") {
        setNetworkInspectorOpen(true);
      }
    } catch (_storageError) {
      // Default to collapsed drawer when sessionStorage is unavailable.
    }
  }

  function renderCubicWindowSparkline() {
    const sampleValues = workspaceState.cubicWindowHistory;
    if (!sampleValues.length) {
      inspectorCubicSparklinePathElement.setAttribute("d", "");
      inspectorCubicSparklineAreaElement.setAttribute("d", "");
      inspectorCubicSparklineRangeElement.textContent = "2 – 256 pkts";
      return;
    }

    const svgWidth = 300;
    const svgHeight = 64;
    const verticalPadding = 6;
    const minimumSample = Math.min(...sampleValues);
    const maximumSample = Math.max(...sampleValues);
    const upperScaleBound = Math.max(20, Math.ceil(maximumSample * 1.15));
    const lowerScaleBound = Math.max(0, Math.floor(Math.min(2, minimumSample)));
    const verticalRange = Math.max(1, upperScaleBound - lowerScaleBound);

    inspectorCubicSparklineRangeElement.textContent =
      `min ${minimumSample.toFixed(1)} · peak ${maximumSample.toFixed(1)} pkts`;

    const pointCoordinates = sampleValues.map((windowPacketsValue, sampleIndex) => {
      const normalizedX =
        sampleValues.length === 1
          ? svgWidth
          : (sampleIndex / (sampleValues.length - 1)) * svgWidth;
      const normalizedRatio = Math.min(
        1,
        Math.max(0, (windowPacketsValue - lowerScaleBound) / verticalRange)
      );
      const plottedY =
        svgHeight - verticalPadding - normalizedRatio * (svgHeight - verticalPadding * 2);
      return {
        xCoordinate: Number(normalizedX.toFixed(1)),
        yCoordinate: Number(plottedY.toFixed(1)),
      };
    });

    if (pointCoordinates.length === 1) {
      const onlyPoint = pointCoordinates[0];
      const flatLinePath = `M 0 ${onlyPoint.yCoordinate} L ${svgWidth} ${onlyPoint.yCoordinate}`;
      inspectorCubicSparklinePathElement.setAttribute("d", flatLinePath);
      inspectorCubicSparklineAreaElement.setAttribute(
        "d",
        `${flatLinePath} L ${svgWidth} ${svgHeight} L 0 ${svgHeight} Z`
      );
      return;
    }

    const linePathSegments = pointCoordinates.map((coordinate, pointIndex) =>
      `${pointIndex === 0 ? "M" : "L"} ${coordinate.xCoordinate} ${coordinate.yCoordinate}`
    );
    const linePathData = linePathSegments.join(" ");
    const lastPoint = pointCoordinates[pointCoordinates.length - 1];
    const firstPoint = pointCoordinates[0];
    const areaPathData =
      `${linePathData} L ${lastPoint.xCoordinate} ${svgHeight} ` +
      `L ${firstPoint.xCoordinate} ${svgHeight} Z`;

    inspectorCubicSparklinePathElement.setAttribute("d", linePathData);
    inspectorCubicSparklineAreaElement.setAttribute("d", areaPathData);
  }

  function formatStreamKindTag(streamKindValue) {
    if (streamKindValue === "global_chat") {
      return "Broadcast";
    }
    if (streamKindValue === "direct_chat") {
      return "Direct";
    }
    if (streamKindValue === "file_upload") {
      return "Upload";
    }
    if (streamKindValue === "file_download") {
      return "Download";
    }
    return "Stream";
  }

  function renderActiveStreamsInspectorList(activeStreams) {
    inspectorActiveStreamsListElement.textContent = "";
    const normalizedStreams = Array.isArray(activeStreams) ? activeStreams : [];
    inspectorActiveStreamsCountElement.textContent = String(normalizedStreams.length);

    if (!normalizedStreams.length) {
      const emptyItemElement = document.createElement("li");
      emptyItemElement.className = "inspector-streams-empty";
      emptyItemElement.textContent = "No active Data Plane Streams.";
      inspectorActiveStreamsListElement.appendChild(emptyItemElement);
      return;
    }

    normalizedStreams.forEach((streamEntry) => {
      const listItemElement = document.createElement("li");
      const isTransferStream =
        streamEntry.stream_kind === "file_upload" ||
        streamEntry.stream_kind === "file_download";
      listItemElement.className = isTransferStream
        ? "inspector-stream-item inspector-stream-item-transfer"
        : "inspector-stream-item";

      const topRowElement = document.createElement("div");
      topRowElement.className = "inspector-stream-top-row";

      const idAndLabelElement = document.createElement("div");
      idAndLabelElement.className = "inspector-stream-id-label";

      const idChipElement = document.createElement("span");
      idChipElement.className =
        streamEntry.stream_kind === "file_download"
          ? "inspector-stream-id-chip inspector-stream-id-chip-download mono-text"
          : "inspector-stream-id-chip mono-text";
      idChipElement.textContent = `S${streamEntry.stream_id}`;

      const nameSpanElement = document.createElement("span");
      nameSpanElement.className = "inspector-stream-name";
      nameSpanElement.textContent = String(streamEntry.label || `Stream ${streamEntry.stream_id}`);
      nameSpanElement.title = nameSpanElement.textContent;

      idAndLabelElement.appendChild(idChipElement);
      idAndLabelElement.appendChild(nameSpanElement);

      const kindTagElement = document.createElement("span");
      kindTagElement.className = "inspector-stream-kind-tag mono-text";
      if (
        isTransferStream &&
        typeof streamEntry.progress_percentage === "number"
      ) {
        kindTagElement.textContent =
          `${formatStreamKindTag(streamEntry.stream_kind)} · ${streamEntry.progress_percentage.toFixed(0)}%`;
      } else {
        kindTagElement.textContent = formatStreamKindTag(streamEntry.stream_kind);
      }

      topRowElement.appendChild(idAndLabelElement);
      topRowElement.appendChild(kindTagElement);

      const metaRowElement = document.createElement("div");
      metaRowElement.className = "inspector-stream-meta-row mono-text";

      const flightTextElement = document.createElement("span");
      flightTextElement.textContent =
        `in-flight ${streamEntry.in_flight_packet_count || 0} · queued ${streamEntry.queued_unsent_packet_count || 0}`;

      const ackTextElement = document.createElement("span");
      ackTextElement.textContent =
        `ack #${streamEntry.highest_acknowledged_sequence_number || 0} · rx #${streamEntry.cumulative_received_sequence_number || 0}`;

      metaRowElement.appendChild(flightTextElement);
      metaRowElement.appendChild(ackTextElement);

      listItemElement.appendChild(topRowElement);
      listItemElement.appendChild(metaRowElement);
      inspectorActiveStreamsListElement.appendChild(listItemElement);
    });
  }

  function renderNetworkInspectorTelemetry() {
    const telemetry = workspaceState.networkTelemetry || {};
    const hasTelemetrySnapshot = Boolean(workspaceState.networkTelemetry);
    const controlPlaneState = String(telemetry.control_plane_state || "disconnected");

    networkInspectorToggleDotElement.classList.remove(
      "inspector-toggle-dot-connected",
      "inspector-toggle-dot-offline"
    );
    inspectorStreamStatusPillElement.classList.remove(
      "inspector-state-pill-live",
      "inspector-state-pill-offline"
    );
    inspectorControlPlaneStateElement.classList.remove(
      "inspector-plane-connected",
      "inspector-plane-offline",
      "inspector-plane-disconnected"
    );

    if (controlPlaneState === "connected") {
      networkInspectorToggleDotElement.classList.add("inspector-toggle-dot-connected");
      inspectorStreamStatusPillElement.classList.add("inspector-state-pill-live");
      inspectorStreamStatusPillElement.textContent = "SSE Live";
      inspectorControlPlaneStateElement.classList.add("inspector-plane-connected");
      inspectorControlPlaneStateElement.textContent = "Connected";
    } else if (controlPlaneState === "offline_reconnecting") {
      networkInspectorToggleDotElement.classList.add("inspector-toggle-dot-offline");
      inspectorStreamStatusPillElement.classList.add("inspector-state-pill-offline");
      inspectorStreamStatusPillElement.textContent = "Offline";
      inspectorControlPlaneStateElement.classList.add("inspector-plane-offline");
      inspectorControlPlaneStateElement.textContent = "Offline · Reconnecting";
    } else {
      inspectorStreamStatusPillElement.textContent = "Idle";
      inspectorControlPlaneStateElement.classList.add("inspector-plane-disconnected");
      inspectorControlPlaneStateElement.textContent = "Disconnected";
    }

    const congestionWindowPackets = Number(telemetry.congestion_window_packets) || 0;
    const availableWindowPackets = Number(telemetry.available_window_packet_count) || 0;
    const slowStartThresholdPackets = Number(telemetry.slow_start_threshold_packets) || 0;
    const inFlightPackets = Number(telemetry.in_flight_packet_count) || 0;
    const sackFastRetransmissionCount =
      Number(telemetry.sack_fast_retransmission_count) || 0;
    const timeoutRetransmissionCount =
      Number(telemetry.timeout_retransmission_count) || 0;
    const totalRetransmissionCount = Number(telemetry.total_retransmission_count) || 0;
    const retransmissionTimeoutMilliseconds =
      Number(telemetry.retransmission_timeout_milliseconds) || 1000;
    const smoothedRoundTripTimeMilliseconds =
      telemetry.smoothed_round_trip_time_milliseconds;

    if (controlPlaneState === "connected") {
      if (typeof smoothedRoundTripTimeMilliseconds === "number") {
        networkInspectorToggleMetricElement.textContent =
          `cwnd ${congestionWindowPackets.toFixed(0)} · ${smoothedRoundTripTimeMilliseconds.toFixed(1)} ms`;
      } else {
        networkInspectorToggleMetricElement.textContent =
          `cwnd ${congestionWindowPackets.toFixed(0)}`;
      }
    } else if (controlPlaneState === "offline_reconnecting") {
      networkInspectorToggleMetricElement.textContent =
        `Outbox ${telemetry.offline_outbox_count || 0}`;
    } else {
      networkInspectorToggleMetricElement.textContent = "cwnd --";
    }

    inspectorSessionIdElement.textContent = telemetry.session_id
      ? `Session #${telemetry.session_id}`
      : "Session --";
    inspectorControlPlaneEndpointElement.textContent =
      telemetry.server_control_plane_endpoint || "--";
    inspectorLocalTcpEndpointElement.textContent =
      telemetry.local_control_plane_endpoint || "--";
    inspectorLocalUdpEndpointElement.textContent =
      telemetry.local_data_plane_udp_endpoint || "--";
    inspectorServerUdpEndpointElement.textContent =
      telemetry.server_data_plane_udp_endpoint || "--";
    inspectorHeartbeatSummaryElement.textContent =
      `${telemetry.heartbeats_sent_count || 0} sent · ${telemetry.heartbeats_acknowledged_count || 0} ack`;

    const congestionPhase = String(telemetry.congestion_phase || "idle");
    inspectorCubicPhaseElement.classList.toggle(
      "inspector-phase-pill-ca",
      congestionPhase === "congestion_avoidance"
    );
    if (congestionPhase === "slow_start") {
      inspectorCubicPhaseElement.textContent =
        `Slow Start · ss ${slowStartThresholdPackets.toFixed(0)}`;
    } else if (congestionPhase === "congestion_avoidance") {
      inspectorCubicPhaseElement.textContent =
        `CUBIC CA · ss ${slowStartThresholdPackets.toFixed(0)}`;
    } else {
      inspectorCubicPhaseElement.textContent = "Idle";
    }

    inspectorCongestionWindowElement.textContent =
      `${congestionWindowPackets.toFixed(1)} pkts`;
    const congestionWindowFillPercentage = Math.min(
      100,
      Math.max(0, (congestionWindowPackets / MAXIMUM_CUBIC_WINDOW_PACKETS) * 100)
    );
    inspectorCubicBarFillElement.style.width =
      `${congestionWindowFillPercentage.toFixed(1)}%`;

    if (typeof smoothedRoundTripTimeMilliseconds === "number") {
      inspectorSmoothedRoundTripTimeElement.textContent =
        `${smoothedRoundTripTimeMilliseconds.toFixed(2)} ms`;
    } else {
      inspectorSmoothedRoundTripTimeElement.textContent =
        hasTelemetrySnapshot && controlPlaneState === "connected"
          ? "Sampling..."
          : "-- ms";
    }
    inspectorRetransmissionTimeoutElement.textContent =
      `RTO ${retransmissionTimeoutMilliseconds.toFixed(1)} ms`;

    inspectorSackRetransmitsElement.textContent = String(sackFastRetransmissionCount);
    inspectorSackRetransmitsElement.classList.toggle(
      "inspector-kpi-value-alert",
      totalRetransmissionCount > 0
    );
    inspectorRetransmitBreakdownElement.textContent =
      `Total ${totalRetransmissionCount} · Timeout ${timeoutRetransmissionCount}`;

    inspectorInFlightPacketsElement.textContent =
      `${inFlightPackets} / ${availableWindowPackets}`;
    inspectorOutboxSummaryElement.textContent =
      `Outbox ${telemetry.offline_outbox_count || 0} queued`;

    const isEncrypted = Boolean(telemetry.is_encrypted);
    inspectorEncryptionBadgeElement.textContent = isEncrypted ? "Encrypted" : "Inactive";
    inspectorEncryptionBadgeElement.classList.toggle(
      "inspector-security-pill-active",
      isEncrypted
    );
    inspectorCipherSuiteElement.textContent = telemetry.cipher_suite || "--";
    inspectorKeyFingerprintElement.textContent =
      telemetry.session_key_fingerprint || "----";
    inspectorCapturedTimestampElement.textContent =
      formatMessageTimestamp(telemetry.captured_at_iso) || "--:--:--";

    renderActiveStreamsInspectorList(telemetry.active_streams);
    renderCubicWindowSparkline();
  }

  function applyNetworkTelemetrySnapshot(telemetryPayload) {
    if (!telemetryPayload || typeof telemetryPayload !== "object") {
      return;
    }
    workspaceState.networkTelemetry = telemetryPayload;
    if (telemetryPayload.control_plane_state === "connected") {
      const congestionWindowSample =
        Number(telemetryPayload.congestion_window_packets) || 0;
      workspaceState.cubicWindowHistory.push(congestionWindowSample);
      if (workspaceState.cubicWindowHistory.length > MAXIMUM_SPARKLINE_SAMPLE_COUNT) {
        workspaceState.cubicWindowHistory.shift();
      }
    } else if (telemetryPayload.control_plane_state === "disconnected") {
      workspaceState.cubicWindowHistory = [];
    }
    renderNetworkInspectorTelemetry();
  }

  function applyStateSnapshot(snapshotPayload) {
    if (!snapshotPayload || typeof snapshotPayload !== "object") {
      return;
    }
    prefillServerAddressFromDefaults(snapshotPayload.defaults);
    workspaceState.isConnected = Boolean(snapshotPayload.is_connected);
    workspaceState.isEncrypted = Boolean(snapshotPayload.is_encrypted);
    workspaceState.isServerUnreachable = Boolean(snapshotPayload.is_server_unreachable);
    workspaceState.session = snapshotPayload.session || null;
    workspaceState.offlineSession = snapshotPayload.offline_session || null;
    if (typeof snapshotPayload.offline_outbox_count === "number") {
      workspaceState.offlineOutboxCount = snapshotPayload.offline_outbox_count;
    }
    if (snapshotPayload.network_telemetry) {
      applyNetworkTelemetrySnapshot(snapshotPayload.network_telemetry);
    }
    if (!workspaceState.isConnected && !workspaceState.isServerUnreachable) {
      if (!snapshotPayload.network_telemetry) {
        workspaceState.networkTelemetry = null;
        workspaceState.cubicWindowHistory = [];
      }
      workspaceState.onlineUsers = [];
      workspaceState.offlineOutboxCount = 0;
      resetChatWorkspaceState();
      renderWorkspaceView();
      return;
    }
    if (Array.isArray(snapshotPayload.online_users)) {
      workspaceState.onlineUsers = snapshotPayload.online_users;
    }
    applyConversationHistory(
      snapshotPayload.global_room_messages,
      snapshotPayload.direct_messages
    );
    applyFileCardsHistory(snapshotPayload.file_cards);
    renderWorkspaceView();
  }

  function handleLiveChatMessage(messageObject) {
    if (!messageObject || typeof messageObject !== "object") {
      return;
    }
    const activeUsername = getActiveOrOfflineUsername();
    const isIncomingFromOtherUser = messageObject.sender_username !== activeUsername;

    if (messageObject.scope === "direct") {
      const otherUsername = resolveOtherUsernameForDirectMessage(messageObject);
      if (!otherUsername) {
        return;
      }
      ensureDirectUsernameRegistered(otherUsername);
      const isNewlyAdded = upsertMessageInList(
        workspaceState.directMessagesByUsername[otherUsername],
        messageObject
      );
      if (
        isNewlyAdded &&
        isIncomingFromOtherUser &&
        !isThreadCurrentlyActive("direct", otherUsername)
      ) {
        workspaceState.unreadCounts.direct[otherUsername] =
          (workspaceState.unreadCounts.direct[otherUsername] || 0) + 1;
      }
      renderThreadNavigation();
      renderOnlineUsersList();
      if (isThreadCurrentlyActive("direct", otherUsername)) {
        renderConversationMessages(true);
      }
      return;
    }

    const isNewlyAddedGlobal = upsertMessageInList(
      workspaceState.globalRoomMessages,
      messageObject
    );
    if (
      isNewlyAddedGlobal &&
      isIncomingFromOtherUser &&
      !isThreadCurrentlyActive("global", null)
    ) {
      workspaceState.unreadCounts.global += 1;
    }
    renderThreadNavigation();
    if (isThreadCurrentlyActive("global", null)) {
      renderConversationMessages(true);
    }
  }

  function handleMessageDeliveryUpdate(deliveryPayload) {
    if (!deliveryPayload || !deliveryPayload.message_id) {
      return;
    }
    if (typeof deliveryPayload.offline_outbox_count === "number") {
      workspaceState.offlineOutboxCount = deliveryPayload.offline_outbox_count;
      renderOfflineReconnectBanner();
    }
    const updatedState = String(deliveryPayload.delivery_state || "delivered").toLowerCase();
    const shouldAllowRollbackToQueued = updatedState === "queued";
    workspaceState.globalRoomMessages.forEach((messageRecord) => {
      if (messageRecord.message_id === deliveryPayload.message_id) {
        messageRecord.delivery_state = shouldAllowRollbackToQueued
          ? "queued"
          : selectMonotonicDeliveryState(messageRecord.delivery_state, updatedState);
      }
    });
    Object.values(workspaceState.directMessagesByUsername).forEach((threadMessages) => {
      threadMessages.forEach((messageRecord) => {
        if (messageRecord.message_id === deliveryPayload.message_id) {
          messageRecord.delivery_state = shouldAllowRollbackToQueued
            ? "queued"
            : selectMonotonicDeliveryState(messageRecord.delivery_state, updatedState);
        }
      });
    });
    renderConversationMessages(false);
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
      showComposerErrorMessage("");
      if (!connectedPayload.is_resumed_session) {
        resetChatWorkspaceState();
        workspaceState.cubicWindowHistory = [];
      }
      workspaceState.isConnected = Boolean(connectedPayload.is_connected);
      workspaceState.isEncrypted = Boolean(connectedPayload.is_encrypted);
      workspaceState.isServerUnreachable = false;
      workspaceState.session = connectedPayload.session || null;
      workspaceState.offlineSession = null;
      if (typeof connectedPayload.offline_outbox_count === "number") {
        workspaceState.offlineOutboxCount = connectedPayload.offline_outbox_count;
      }
      renderWorkspaceView();
    });

    eventSource.addEventListener("history_sync", (streamEvent) => {
      const historyPayload = JSON.parse(streamEvent.data);
      applyConversationHistory(
        historyPayload.global_room_messages,
        historyPayload.direct_messages
      );
      applyFileCardsHistory(historyPayload.file_cards);
      renderThreadNavigation();
      renderOnlineUsersList();
      renderConversationMessages(true);
    });

    eventSource.addEventListener("file_card", (streamEvent) => {
      const filePayload = JSON.parse(streamEvent.data);
      handleLiveFileCardEvent(filePayload.file_card, false);
    });

    eventSource.addEventListener("file_transfer_progress", (streamEvent) => {
      const progressPayload = JSON.parse(streamEvent.data);
      handleLiveFileCardEvent(progressPayload.file_card, true);
    });

    eventSource.addEventListener("presence_update", (streamEvent) => {
      const presencePayload = JSON.parse(streamEvent.data);
      if (Array.isArray(presencePayload.online_users)) {
        workspaceState.onlineUsers = presencePayload.online_users;
        renderThreadNavigation();
        renderOnlineUsersList();
      }
    });

    eventSource.addEventListener("chat_message", (streamEvent) => {
      const chatPayload = JSON.parse(streamEvent.data);
      if (typeof chatPayload.offline_outbox_count === "number") {
        workspaceState.offlineOutboxCount = chatPayload.offline_outbox_count;
        renderOfflineReconnectBanner();
      }
      handleLiveChatMessage(chatPayload.message);
    });

    eventSource.addEventListener("message_delivery", (streamEvent) => {
      const deliveryPayload = JSON.parse(streamEvent.data);
      handleMessageDeliveryUpdate(deliveryPayload);
    });

    eventSource.addEventListener("network_telemetry", (streamEvent) => {
      const telemetryEnvelope = JSON.parse(streamEvent.data);
      applyNetworkTelemetrySnapshot(telemetryEnvelope.telemetry);
    });

    eventSource.addEventListener("session_disconnected", (streamEvent) => {
      const disconnectedPayload = JSON.parse(streamEvent.data);
      const wasConnected = workspaceState.isConnected;
      workspaceState.isConnected = false;
      workspaceState.isEncrypted = false;
      workspaceState.session = null;
      workspaceState.onlineUsers = [];

      if (disconnectedPayload.is_server_unreachable) {
        workspaceState.isServerUnreachable = true;
        workspaceState.offlineSession =
          disconnectedPayload.offline_session || workspaceState.offlineSession;
        if (typeof disconnectedPayload.offline_outbox_count === "number") {
          workspaceState.offlineOutboxCount = disconnectedPayload.offline_outbox_count;
        }
        if (Array.isArray(disconnectedPayload.global_room_messages)) {
          disconnectedPayload.global_room_messages.forEach((disconnectedMessage) => {
            if (disconnectedMessage && disconnectedMessage.delivery_state === "queued") {
              handleMessageDeliveryUpdate({
                message_id: disconnectedMessage.message_id,
                delivery_state: "queued",
              });
            }
          });
        }
        if (
          disconnectedPayload.direct_messages &&
          typeof disconnectedPayload.direct_messages === "object"
        ) {
          Object.values(disconnectedPayload.direct_messages).forEach((threadMessages) => {
            if (!Array.isArray(threadMessages)) {
              return;
            }
            threadMessages.forEach((disconnectedMessage) => {
              if (disconnectedMessage && disconnectedMessage.delivery_state === "queued") {
                handleMessageDeliveryUpdate({
                  message_id: disconnectedMessage.message_id,
                  delivery_state: "queued",
                });
              }
            });
          });
        }
        applyFileCardsHistory(disconnectedPayload.file_cards);
        renderWorkspaceView();
        return;
      }

      workspaceState.isServerUnreachable = false;
      workspaceState.offlineSession = null;
      workspaceState.offlineOutboxCount = 0;
      resetChatWorkspaceState();
      passwordInputElement.value = "";
      renderWorkspaceView();

      if (wasConnected && disconnectedPayload.reason && disconnectedPayload.reason !== "user_requested") {
        showAuthNoticeMessage("Disconnected from Server. Sign in again when the Server is available.");
      }
    });
  }

  async function requestOnDemandFileDownload(fileId) {
    if (!fileId) {
      return;
    }
    showComposerErrorMessage("");
    try {
      const downloadResponse = await fetch("/api/files/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ file_id: fileId }),
      });
      const responsePayload = await downloadResponse.json();
      if (!downloadResponse.ok || !responsePayload.ok) {
        showComposerErrorMessage(
          responsePayload.message || "Unable to start on-demand File Transfer download."
        );
        return;
      }
      if (responsePayload.file_card) {
        handleLiveFileCardEvent(responsePayload.file_card, true);
      }
    } catch (_downloadError) {
      showComposerErrorMessage("Local UI Bridge is unreachable.");
    }
  }

  async function uploadSelectedFileObject(selectedFileObject) {
    if (!selectedFileObject || workspaceState.isUploadingFile) {
      return;
    }
    if (!workspaceState.isConnected) {
      showComposerErrorMessage("Connect to a LanStream Server before sharing files.");
      return;
    }
    showComposerErrorMessage("");
    workspaceState.isUploadingFile = true;
    attachFileButtonElement.disabled = true;

    const querySearchParams = new URLSearchParams();
    querySearchParams.set("filename", selectedFileObject.name || "shared-file.bin");
    if (
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername
    ) {
      querySearchParams.set("scope", "direct");
      querySearchParams.set(
        "recipient_username",
        workspaceState.activeThread.otherUsername
      );
    } else {
      querySearchParams.set("scope", "global");
    }

    try {
      const uploadResponse = await fetch(
        `/api/files/upload?${querySearchParams.toString()}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: selectedFileObject,
        }
      );
      const responsePayload = await uploadResponse.json();
      if (!uploadResponse.ok || !responsePayload.ok) {
        showComposerErrorMessage(
          responsePayload.message || "Unable to start 1-to-1 UDP File Transfer."
        );
        return;
      }
      if (responsePayload.file_card) {
        handleLiveFileCardEvent(responsePayload.file_card, false);
      }
    } catch (_uploadError) {
      showComposerErrorMessage("Local UI Bridge is unreachable during file upload.");
    } finally {
      workspaceState.isUploadingFile = false;
      renderOfflineReconnectBanner();
      fileUploadInputElement.value = "";
    }
  }

  function handleLiveFileCardEvent(fileCardObject, isProgressOnlyUpdate) {
    if (!fileCardObject || typeof fileCardObject !== "object") {
      return;
    }
    const activeUsername = getActiveOrOfflineUsername();
    const isIncomingFromOtherUser = fileCardObject.sender_username !== activeUsername;
    const isNewlyAdded = upsertFileCardRecord(fileCardObject);

    if (isNewlyAdded && isIncomingFromOtherUser && !isProgressOnlyUpdate) {
      if (fileCardObject.scope === "direct") {
        const otherUsername = resolveOtherUsernameForDirectMessage(fileCardObject);
        if (otherUsername && !isThreadCurrentlyActive("direct", otherUsername)) {
          workspaceState.unreadCounts.direct[otherUsername] =
            (workspaceState.unreadCounts.direct[otherUsername] || 0) + 1;
        }
      } else if (!isThreadCurrentlyActive("global", null)) {
        workspaceState.unreadCounts.global += 1;
      }
    }

    renderThreadNavigation();
    renderOnlineUsersList();

    const updatedRecord = workspaceState.fileCardsById[String(fileCardObject.file_id)];
    if (!doesFileCardMatchActiveThread(updatedRecord)) {
      return;
    }
    if (isProgressOnlyUpdate && updateRenderedFileCardInPlace(updatedRecord)) {
      return;
    }
    renderConversationMessages(true);
  }

  async function submitOutgoingMessage() {
    showComposerErrorMessage("");
    const messageBody = messageBodyInputElement.value;
    if (!messageBody.trim()) {
      return;
    }

    const requestBody =
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername
        ? {
            scope: "direct",
            recipient_username: workspaceState.activeThread.otherUsername,
            body: messageBody,
          }
        : {
            scope: "global",
            body: messageBody,
          };

    sendMessageButtonElement.disabled = true;
    try {
      const sendResponse = await fetch("/api/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
      });
      const responsePayload = await sendResponse.json();
      if (!sendResponse.ok || !responsePayload.ok) {
        showComposerErrorMessage(
          responsePayload.message || "Unable to dispatch chat message."
        );
        return;
      }

      messageBodyInputElement.value = "";
      messageBodyInputElement.style.height = "";
      if (responsePayload.message) {
        handleLiveChatMessage(responsePayload.message);
      }
    } catch (_sendError) {
      showComposerErrorMessage("Local UI Bridge is unreachable.");
    } finally {
      sendMessageButtonElement.disabled = false;
      messageBodyInputElement.focus();
    }
  }

  globalRoomThreadButtonElement.addEventListener("click", () => {
    selectConversationThread("global", null);
  });

  networkInspectorToggleButtonElement.addEventListener("click", () => {
    setNetworkInspectorOpen(!workspaceState.isNetworkInspectorOpen);
  });

  networkInspectorCloseButtonElement.addEventListener("click", () => {
    setNetworkInspectorOpen(false);
  });

  document.addEventListener("keydown", (keyboardEvent) => {
    if (
      keyboardEvent.altKey &&
      !keyboardEvent.ctrlKey &&
      !keyboardEvent.metaKey &&
      keyboardEvent.key.toLowerCase() === "i" &&
      !workspaceViewElement.hidden
    ) {
      keyboardEvent.preventDefault();
      setNetworkInspectorOpen(!workspaceState.isNetworkInspectorOpen);
    }
  });

  async function attemptReconnectSession() {
    if (workspaceState.isReconnecting || workspaceState.isConnected) {
      return;
    }
    workspaceState.isReconnecting = true;
    showComposerErrorMessage("");
    renderOfflineReconnectBanner();

    try {
      const reconnectResponse = await fetch("/api/reconnect", {
        method: "POST",
      });
      const responsePayload = await reconnectResponse.json();
      if (!reconnectResponse.ok || !responsePayload.ok) {
        showComposerErrorMessage(
          responsePayload.message || "Server is still unreachable. Try again shortly."
        );
        return;
      }
      workspaceState.isConnected = Boolean(responsePayload.is_connected);
      workspaceState.isEncrypted = Boolean(responsePayload.is_encrypted);
      workspaceState.isServerUnreachable = false;
      workspaceState.session = responsePayload.session || null;
      workspaceState.offlineSession = null;
      if (typeof responsePayload.offline_outbox_count === "number") {
        workspaceState.offlineOutboxCount = responsePayload.offline_outbox_count;
      }
      renderWorkspaceView();
    } catch (_reconnectError) {
      showComposerErrorMessage("Local UI Bridge is unreachable.");
    } finally {
      workspaceState.isReconnecting = false;
      renderOfflineReconnectBanner();
    }
  }

  reconnectButtonElement.addEventListener("click", async () => {
    await attemptReconnectSession();
  });

  attachFileButtonElement.addEventListener("click", () => {
    if (!workspaceState.isUploadingFile && workspaceState.isConnected) {
      fileUploadInputElement.click();
    }
  });

  fileUploadInputElement.addEventListener("change", async () => {
    const pickedFile =
      fileUploadInputElement.files && fileUploadInputElement.files[0]
        ? fileUploadInputElement.files[0]
        : null;
    if (pickedFile) {
      await uploadSelectedFileObject(pickedFile);
    }
  });

  conversationFeedElement.addEventListener("dragenter", (dragEvent) => {
    dragEvent.preventDefault();
    if (!workspaceState.isConnected) {
      return;
    }
    workspaceState.dragEnterDepthCount += 1;
    fileDropOverlayElement.hidden = false;
  });

  conversationFeedElement.addEventListener("dragover", (dragEvent) => {
    dragEvent.preventDefault();
    if (dragEvent.dataTransfer) {
      dragEvent.dataTransfer.dropEffect = "copy";
    }
  });

  conversationFeedElement.addEventListener("dragleave", (dragEvent) => {
    dragEvent.preventDefault();
    workspaceState.dragEnterDepthCount = Math.max(
      0,
      workspaceState.dragEnterDepthCount - 1
    );
    if (workspaceState.dragEnterDepthCount === 0) {
      fileDropOverlayElement.hidden = true;
    }
  });

  conversationFeedElement.addEventListener("drop", async (dropEvent) => {
    dropEvent.preventDefault();
    workspaceState.dragEnterDepthCount = 0;
    fileDropOverlayElement.hidden = true;
    const droppedFile =
      dropEvent.dataTransfer &&
      dropEvent.dataTransfer.files &&
      dropEvent.dataTransfer.files[0]
        ? dropEvent.dataTransfer.files[0]
        : null;
    if (droppedFile) {
      await uploadSelectedFileObject(droppedFile);
    }
  });

  messageComposerFormElement.addEventListener("submit", async (submitEvent) => {
    submitEvent.preventDefault();
    await submitOutgoingMessage();
  });

  messageBodyInputElement.addEventListener("keydown", async (keyboardEvent) => {
    if (keyboardEvent.key === "Enter" && !keyboardEvent.shiftKey) {
      keyboardEvent.preventDefault();
      await submitOutgoingMessage();
    }
  });

  messageBodyInputElement.addEventListener("input", () => {
    messageBodyInputElement.style.height = "auto";
    messageBodyInputElement.style.height = `${Math.min(messageBodyInputElement.scrollHeight, 128)}px`;
  });

  serverAddressInputElement.addEventListener("input", () => {
    workspaceState.hasPrefilledServerAddress = true;
  });

  discoverServersButtonElement.addEventListener("click", async () => {
    await runLanServerDiscovery();
  });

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

  restoreNetworkInspectorDrawerPreference();
  connectSseEventStream();
})();
