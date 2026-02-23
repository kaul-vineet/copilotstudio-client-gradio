# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.

# enable logging for Microsoft Agents library
# for more information, see README.md for Quickstart Agent
import logging
ms_agents_logger = logging.getLogger("microsoft_agents")
ms_agents_logger.addHandler(logging.StreamHandler())
ms_agents_logger.setLevel(logging.INFO)

import sys
from os import environ
import asyncio
import webbrowser
import time
import json
import os
import gradio as gr
import keyring
from cryptography.fernet import Fernet

from dotenv import load_dotenv

from msal import PublicClientApplication

from microsoft_agents.activity import ActivityTypes, Activity, ConversationAccount
from microsoft_agents.copilotstudio.client import (
    ConnectionSettings,
    CopilotClient,
)

from .local_token_cache import LocalTokenCache

logger = logging.getLogger(__name__)
logger.addHandler(logging.StreamHandler())
logger.setLevel(logging.DEBUG)

load_dotenv()

TOKEN_CACHE = LocalTokenCache("./.local_token_cache.json")

# Holds the Allow/Cancel action payloads when a consent card is pending
_pending_consent: dict | None = None

KEYRING_SERVICE = "copilotstudio-client"
_KEYRING_ENC_KEY_USERNAME = "token-enc-key"
_SCOPES = ["https://api.powerplatform.com/.default"]
_TOKEN_STORE_PATH = "./.token_store.bin"


def _get_or_create_enc_key() -> bytes:
    """Return the Fernet key from keyring, creating and storing one if absent."""
    raw = keyring.get_password(KEYRING_SERVICE, _KEYRING_ENC_KEY_USERNAME)
    if raw:
        return raw.encode()
    key = Fernet.generate_key()          # 44-byte base64 URL-safe string — well within keyring limits
    keyring.set_password(KEYRING_SERVICE, _KEYRING_ENC_KEY_USERNAME, key.decode())
    logger.debug("New token encryption key generated and saved to keyring.")
    return key


def _save_token_store(app_client_id: str, tenant_id: str, response: dict) -> None:
    """Encrypt token data and write ciphertext to disk; key lives in keyring."""
    data = {
        "access_token": response.get("access_token", ""),
        "refresh_token": response.get("refresh_token", ""),
        "expires_at": time.time() + response.get("expires_in", 3600),
        "app_client_id": app_client_id,
        "tenant_id": tenant_id,
    }
    key = _get_or_create_enc_key()
    ciphertext = Fernet(key).encrypt(json.dumps(data).encode())
    with open(_TOKEN_STORE_PATH, "wb") as f:
        f.write(ciphertext)
    logger.debug("Token encrypted and saved to token store.")


def _load_token_store(app_client_id: str, tenant_id: str) -> dict | None:
    """Decrypt and return stored token data, or None if unavailable/invalid."""
    if not os.path.exists(_TOKEN_STORE_PATH):
        return None
    raw_key = keyring.get_password(KEYRING_SERVICE, _KEYRING_ENC_KEY_USERNAME)
    if not raw_key:
        return None
    try:
        with open(_TOKEN_STORE_PATH, "rb") as f:
            ciphertext = f.read()
        data = json.loads(Fernet(raw_key.encode()).decrypt(ciphertext).decode())
        # Reject data belonging to a different app/tenant
        if data.get("app_client_id") != app_client_id or data.get("tenant_id") != tenant_id:
            return None
        return data
    except Exception:
        logger.warning("Failed to decrypt token store; will re-authenticate.")
        return None


async def open_browser(url: str):
    logger.debug(f"Opening browser at {url}")
    await asyncio.get_event_loop().run_in_executor(None, lambda: webbrowser.open(url))


def acquire_token(app_client_id, tenant_id):
    # --- 1. Check encrypted token store ---
    stored = _load_token_store(app_client_id, tenant_id)
    if stored and stored.get("access_token"):
        time_remaining = stored.get("expires_at", 0) - time.time()

        if time_remaining > 3600:
            logger.debug(f"Using keyring token ({int(time_remaining)}s remaining).")
            return stored["access_token"]

        # Token has <1 hour left — try to refresh it
        if stored.get("refresh_token"):
            logger.debug("Token expiring soon (<1 hour). Attempting refresh.")
            pca = PublicClientApplication(
                client_id=app_client_id,
                authority=f"https://login.microsoftonline.com/{tenant_id}",
                token_cache=TOKEN_CACHE,
            )
            try:
                response = pca.acquire_token_by_refresh_token(
                    stored["refresh_token"], scopes=_SCOPES
                )
                if response and "access_token" in response:
                    _save_token_store(app_client_id, tenant_id, response)
                    logger.debug("Token refreshed and saved to token store.")
                    return response["access_token"]
                else:
                    logger.warning("Refresh token exchange failed; falling back to full auth.")
            except Exception as e:
                logger.error(f"Error refreshing token: {e}. Falling back to full auth.")

    # --- 2. Fall back to MSAL silent / interactive auth ---
    pca = PublicClientApplication(
        client_id=app_client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
        token_cache=TOKEN_CACHE,
    )

    response = None
    retry_interactive = False
    try:
        accounts = pca.get_accounts()
        if accounts:
            response = pca.acquire_token_silent(_SCOPES, account=accounts[0])
            if not response or "access_token" not in response:
                retry_interactive = True
        else:
            retry_interactive = True
    except Exception as e:
        retry_interactive = True
        logger.error(f"Error acquiring token silently: {e}. Going to attempt interactive login.")

    if retry_interactive:
        logger.debug("Attempting interactive login...")
        response = pca.acquire_token_interactive(scopes=_SCOPES)

    if response and "access_token" in response:
        _save_token_store(app_client_id, tenant_id, response)
        return response["access_token"]

    return None


def create_client():
    settings = ConnectionSettings(
        environment_id=environ.get("COPILOTSTUDIOAGENT__ENVIRONMENTID"),
        agent_identifier=environ.get("COPILOTSTUDIOAGENT__SCHEMANAME"),
        cloud=None,
        copilot_agent_type=None,
        custom_power_platform_cloud=None,
    )
    token = acquire_token(
        app_client_id=environ.get("COPILOTSTUDIOAGENT__AGENTAPPID"),
        tenant_id=environ.get("COPILOTSTUDIOAGENT__TENANTID"),
    )
    copilot_client = CopilotClient(settings, token)
    return copilot_client


async def ainput(string: str) -> str:
    await asyncio.get_event_loop().run_in_executor(
        None, lambda s=string: sys.stdout.write(s + " ")
    )
    return await asyncio.get_event_loop().run_in_executor(None, sys.stdin.readline)

async def main():
    global copilot_client, conversation_id
    copilot_client = create_client()

    last_action = None
    async for action in copilot_client.start_conversation(True):
        logger.debug(f"[start_conversation] type={action.type!r} text={action.text!r}")
        last_action = action

    if last_action is None:
        raise RuntimeError("start_conversation yielded no actions; cannot get conversation id.")

    conversation_id = getattr(last_action.conversation, "id", None)
    logger.debug(f"[main] conversation_id={conversation_id!r}")

def _parse_consent_card(reply) -> tuple[str, dict, dict] | None:
    """Extract (display_text, allow_data, cancel_data) from a consent card activity."""
    attachments = getattr(reply, "attachments", None) or []
    for attachment in attachments:
        content = getattr(attachment, "content", None) or {}
        if content.get("type") != "AdaptiveCard":
            continue
        # Collect TextBlock lines for display
        lines = []
        allow_data = {}
        cancel_data = {}
        for block in content.get("body", []):
            if block.get("type") == "TextBlock" and block.get("text"):
                lines.append(block["text"].strip())
            if block.get("type") == "ColumnSet":
                for col in block.get("columns", []):
                    for item in col.get("items", []):
                        if item.get("type") == "ActionSet":
                            for action in item.get("actions", []):
                                if action.get("title", "").lower() == "allow":
                                    allow_data = action.get("data", {})
                                elif action.get("title", "").lower() == "cancel":
                                    cancel_data = action.get("data", {})
        if lines:
            return "\n\n".join(lines), allow_data, cancel_data
    return None


async def slow_echo(message, history):
    global _pending_consent

    # --- Handle pending consent response ---
    if _pending_consent and message.strip().lower() in ("allow", "cancel"):
        action_data = (
            _pending_consent["allow"] if message.strip().lower() == "allow"
            else _pending_consent["cancel"]
        )
        _pending_consent = None
        activity = Activity(
            type=ActivityTypes.message,
            value=action_data,
            conversation=ConversationAccount(id=conversation_id),
        )
        async for reply in copilot_client.ask_question_with_activity(activity):
            logger.debug(f"[consent_reply] type={reply.type!r} text={reply.text!r}")
            if reply.type == ActivityTypes.message and reply.text:
                for i in range(len(reply.text)):
                    await asyncio.sleep(0.001)
                    yield reply.text[: i + 1]
                return
        yield ""
        return

    # --- Normal message flow ---
    yielded = False
    replies = copilot_client.ask_question(message, conversation_id)
    async for reply in replies:
        logger.debug(f"[ask_question] type={reply.type!r} text={reply.text!r}")
        if reply.type == ActivityTypes.message:
            if reply.name == "connectors/consentCard":
                parsed = _parse_consent_card(reply)
                if parsed:
                    display_text, allow_data, cancel_data = parsed
                    _pending_consent = {"allow": allow_data, "cancel": cancel_data}
                    consent_msg = (
                        f"{display_text}\n\n"
                        "Type **allow** to connect or **cancel** to decline."
                    )
                    yield consent_msg
                    yielded = True
            elif reply.text:
                for i in range(len(reply.text)):
                    await asyncio.sleep(0.001)
                    yield reply.text[: i + 1]
                yielded = True
    if not yielded:
        yield ""
    
with gr.Blocks() as demo:
    chatbot = gr.ChatInterface(
    slow_echo,
    type="messages",
    flagging_mode="manual",
    flagging_options=["Like", "Spam", "Inappropriate", "Other"],
    save_history=True,
    )
    
if __name__ == "__main__":
    asyncio.run(main())
    demo.launch()