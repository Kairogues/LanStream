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

  const conversationFeedElement = document.getElementById("conversation-feed");
  const messageListElement = document.getElementById("message-list");
  const composerErrorBannerElement = document.getElementById("composer-error-banner");
  const messageComposerFormElement = document.getElementById("message-composer-form");
  const messageBodyInputElement = document.getElementById("message-body-input");
  const sendMessageButtonElement = document.getElementById("send-message-button");

  const AVATAR_COLOR_PALETTE = [
    { background: "#dbeafe", border: "#bfdbfe", foreground: "#1e40af" },
    { background: "#d1fae5", border: "#a7f3d0", foreground: "#065f46" },
    { background: "#fef3c7", border: "#fde68a", foreground: "#92400e" },
    { background: "#ede9fe", border: "#ddd6fe", foreground: "#5b21b6" },
    { background: "#fce7f3", border: "#fbcfe8", foreground: "#9d174d" },
    { background: "#e0f2fe", border: "#bae6fd", foreground: "#075985" },
  ];

  const DELIVERY_STATE_LABELS = {
    queued: "Queued",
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
    session: null,
    onlineUsers: [],
    globalRoomMessages: [],
    directMessagesByUsername: {},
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
    const activeUsername = workspaceState.session ? workspaceState.session.username : null;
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
    const activeUsername = workspaceState.session ? workspaceState.session.username : null;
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
    workspaceState.knownDirectUsernames = [];
    workspaceState.activeThread = { scope: "global", otherUsername: null };
    workspaceState.unreadCounts = { global: 0, direct: {} };
    showComposerErrorMessage("");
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

  function renderConversationMessages(shouldScrollToBottom) {
    const activeUsername = workspaceState.session ? workspaceState.session.username : null;
    const activeMessages =
      workspaceState.activeThread.scope === "direct" &&
      workspaceState.activeThread.otherUsername
        ? workspaceState.directMessagesByUsername[
            workspaceState.activeThread.otherUsername
          ] || []
        : workspaceState.globalRoomMessages;

    messageListElement.textContent = "";

    if (!activeMessages.length) {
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

    activeMessages.forEach((messageRecord) => {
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

    renderActiveThreadHeaderAndComposer();
    renderThreadNavigation();
    renderOnlineUsersList();
    renderConversationMessages(true);
  }

  function applyStateSnapshot(snapshotPayload) {
    if (!snapshotPayload || typeof snapshotPayload !== "object") {
      return;
    }
    prefillServerAddressFromDefaults(snapshotPayload.defaults);
    workspaceState.isConnected = Boolean(snapshotPayload.is_connected);
    workspaceState.isEncrypted = Boolean(snapshotPayload.is_encrypted);
    workspaceState.session = snapshotPayload.session || null;
    if (!workspaceState.isConnected) {
      workspaceState.onlineUsers = [];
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
    renderWorkspaceView();
  }

  function handleLiveChatMessage(messageObject) {
    if (!messageObject || typeof messageObject !== "object") {
      return;
    }
    const activeUsername = workspaceState.session ? workspaceState.session.username : null;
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
    const updatedState = deliveryPayload.delivery_state || "delivered";
    workspaceState.globalRoomMessages.forEach((messageRecord) => {
      if (messageRecord.message_id === deliveryPayload.message_id) {
        messageRecord.delivery_state = selectMonotonicDeliveryState(
          messageRecord.delivery_state,
          updatedState
        );
      }
    });
    Object.values(workspaceState.directMessagesByUsername).forEach((threadMessages) => {
      threadMessages.forEach((messageRecord) => {
        if (messageRecord.message_id === deliveryPayload.message_id) {
          messageRecord.delivery_state = selectMonotonicDeliveryState(
            messageRecord.delivery_state,
            updatedState
          );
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
      resetChatWorkspaceState();
      workspaceState.isConnected = Boolean(connectedPayload.is_connected);
      workspaceState.isEncrypted = Boolean(connectedPayload.is_encrypted);
      workspaceState.session = connectedPayload.session || null;
      renderWorkspaceView();
    });

    eventSource.addEventListener("history_sync", (streamEvent) => {
      const historyPayload = JSON.parse(streamEvent.data);
      applyConversationHistory(
        historyPayload.global_room_messages,
        historyPayload.direct_messages
      );
      renderThreadNavigation();
      renderOnlineUsersList();
      renderConversationMessages(true);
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
      handleLiveChatMessage(chatPayload.message);
    });

    eventSource.addEventListener("message_delivery", (streamEvent) => {
      const deliveryPayload = JSON.parse(streamEvent.data);
      handleMessageDeliveryUpdate(deliveryPayload);
    });

    eventSource.addEventListener("session_disconnected", (streamEvent) => {
      const disconnectedPayload = JSON.parse(streamEvent.data);
      const wasConnected = workspaceState.isConnected;
      workspaceState.isConnected = false;
      workspaceState.isEncrypted = false;
      workspaceState.session = null;
      workspaceState.onlineUsers = [];
      resetChatWorkspaceState();
      passwordInputElement.value = "";
      renderWorkspaceView();

      if (wasConnected && disconnectedPayload.reason && disconnectedPayload.reason !== "user_requested") {
        showAuthNoticeMessage("Disconnected from Server. Sign in again when the Server is available.");
      }
    });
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

  connectSseEventStream();
})();
