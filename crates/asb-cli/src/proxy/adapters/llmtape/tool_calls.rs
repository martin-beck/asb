//! llmtape provider-response tool-call extraction.
use crate::proxy::tool_calls::ToolCall;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
const MAX_EVENTS: usize = 16_384;
const INVALID_IDENTITY: &str = "";

pub(crate) fn from_cassette(path: &Path) -> Option<Vec<ToolCall>> {
    let text = crate::models::read_replay_cassette(path).ok()?;
    from_cassette_text(&text)
}

fn from_cassette_text(text: &str) -> Option<Vec<ToolCall>> {
    let interactions = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let timing_index = TimingIndex::new(&interactions);
    let mut calls = Vec::new();
    let mut identities = HashMap::<String, usize>::new();
    let mut identities_complete = true;
    for (index, interaction) in interactions.iter().enumerate() {
        let response = interaction
            .get("response")
            .and_then(|value| value.get("body"))
            .and_then(Value::as_str);
        let Some(response) = response else {
            identities_complete = false;
            continue;
        };
        let timestamp = interaction
            .pointer("/timing/response_observed_unix_ms")
            .and_then(Value::as_u64)
            .map(u128::from);
        if let Ok(value) = serde_json::from_str::<Value>(response) {
            collect_complete_call_identities(&value, &mut identities);
        } else if let Some(items) = complete_chat_stream(response) {
            for item in items.values() {
                count_call_identity(item, &mut identities);
            }
        } else if let Some(items) = complete_responses_stream(response) {
            for item in items.values() {
                count_call_identity(item, &mut identities);
            }
        } else if complete_tool_free_chat_stream(response) {
            // A fully framed response without calls cannot hide an identity.
        } else {
            // Unverified streaming framing can hide a duplicate identity in
            // another event, so no cassette-wide uniqueness claim is safe.
            identities_complete = false;
            let mut saw_data = false;
            for line in response
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
            {
                saw_data = true;
                let line = line.trim();
                if line == "[DONE]" {
                    continue;
                }
                match serde_json::from_str::<Value>(line) {
                    Ok(value) => collect_complete_call_identities(&value, &mut identities),
                    Err(_) => identities_complete = false,
                }
            }
            if !saw_data {
                identities_complete = false;
            }
        }
        if identities.len() > MAX_EVENTS || identities.contains_key(INVALID_IDENTITY) {
            identities_complete = false;
            identities.clear();
        }
        collect_response(response, timestamp, (&timing_index, index), &mut calls);
    }
    if calls.len() > MAX_EVENTS {
        return None;
    }
    for call in &mut calls {
        if call
            .id
            .as_ref()
            .is_some_and(|id| !identities_complete || identities.get(id).copied().unwrap_or(0) != 1)
        {
            call.id = None;
        }
    }
    Some(calls)
}

fn collect_response(
    response: &str,
    timestamp: Option<u128>,
    following: (&TimingIndex, usize),
    calls: &mut Vec<ToolCall>,
) {
    // Call identifiers are only unique within a provider response.  llmtape
    // deliberately normalizes each response independently, so a cassette can
    // legitimately contain `<asb-call-1>` in many distinct turns.  Keep the
    // de-duplication boundary here: it removes repeated SSE fragments without
    // collapsing real calls from later responses.
    let response_start = calls.len();
    let mut response_call_ids = HashSet::new();
    if let Ok(value) = serde_json::from_str::<Value>(response) {
        let mut identities = HashMap::new();
        collect_complete_call_identities(&value, &mut identities);
        collect(
            &value,
            timestamp,
            following,
            false,
            &mut response_call_ids,
            calls,
        );
        for call in &mut calls[response_start..] {
            if call
                .id
                .as_ref()
                .is_some_and(|id| identities.get(id).copied().unwrap_or(0) != 1)
            {
                call.id = None;
            }
        }
        return;
    }
    if let Some(items) = complete_chat_stream(response) {
        for item in items.values() {
            record(
                item,
                "tool_call",
                timestamp,
                following,
                false,
                &mut response_call_ids,
                calls,
            );
        }
        return;
    }
    if let Some(items) = complete_responses_stream(response) {
        for item in items.values() {
            record(
                item,
                "function_call",
                timestamp,
                following,
                false,
                &mut response_call_ids,
                calls,
            );
        }
        return;
    }
    // Streaming providers put JSON values in SSE `data:` lines.  The same
    // response may contain partial deltas, so only complete tool-call shapes
    // are retained and duplicate ids are suppressed below.
    for line in response
        .lines()
        .filter_map(|line| line.strip_prefix("data:").map(str::trim))
    {
        if line != "[DONE]"
            && let Ok(value) = serde_json::from_str::<Value>(line)
        {
            collect(
                &value,
                timestamp,
                following,
                true,
                &mut response_call_ids,
                calls,
            );
        }
    }
    // Generic stream fragments do not prove a unique invocation identity.
    for call in &mut calls[response_start..] {
        call.id = None;
    }
}

#[derive(Default)]
struct ChatCall {
    id: Option<String>,
    name: Option<String>,
    arguments: String,
    has_arguments: bool,
    is_function: bool,
}

fn complete_tool_free_chat_stream(response: &str) -> bool {
    let mut ended = false;
    let mut event_data = false;
    let mut response_id: Option<String> = None;
    let mut choices = BTreeMap::<u64, Option<String>>::new();
    let mut terminal_usage = HashSet::new();
    for line in response.lines() {
        if line.is_empty() {
            event_data = false;
            continue;
        }
        if line.starts_with(":") {
            continue;
        }
        if event_data || ended {
            return false;
        }
        event_data = true;
        let Some(line) = line.strip_prefix("data:").map(str::trim) else {
            return false;
        };
        if line == "[DONE]" {
            ended = true;
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        if value.get("object").and_then(Value::as_str) != Some("chat.completion.chunk")
            || contains_tool_call(&value)
        {
            return false;
        }
        let Some(id) = value.get("id").and_then(Value::as_str) else {
            return false;
        };
        if id.is_empty() || id.len() > 256 || response_id.as_deref().is_some_and(|old| old != id) {
            return false;
        }
        response_id.get_or_insert_with(|| id.to_owned());
        let Some(items) = value.get("choices").and_then(Value::as_array) else {
            return false;
        };
        for choice in items {
            let Some(index) = choice.get("index").and_then(Value::as_u64) else {
                return false;
            };
            if choices.len() >= MAX_EVENTS && !choices.contains_key(&index) {
                return false;
            }
            let Some(delta) = choice.get("delta").and_then(Value::as_object) else {
                return false;
            };
            let state = choices.entry(index).or_default();
            if let Some(previous) = state.as_deref() {
                let repeats_terminal = choice.get("finish_reason").and_then(Value::as_str)
                    == Some(previous)
                    && value.get("usage").is_some_and(Value::is_object)
                    && delta.iter().all(|(name, value)| {
                        matches!(name.as_str(), "content" | "reasoning")
                            && (value.is_null() || value.as_str() == Some(""))
                            || name == "role" && value.as_str() == Some("assistant")
                    });
                if !repeats_terminal || !terminal_usage.insert(index) {
                    return false;
                }
                continue;
            }
            if let Some(reason) = choice.get("finish_reason").filter(|value| !value.is_null()) {
                let Some(reason) = reason.as_str() else {
                    return false;
                };
                if !matches!(reason, "stop" | "length" | "content_filter") {
                    return false;
                }
                *state = Some(reason.to_owned());
            }
        }
    }
    ended && !choices.is_empty() && choices.values().all(Option::is_some)
}

/// Accept only a completed Chat Completions stream with unique, fully
/// reconstructed calls. An ambiguous stream remains useful for counting, but
/// never supplies identities for cross-source attribution.
fn complete_chat_stream(response: &str) -> Option<BTreeMap<(u64, u64), Value>> {
    const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
    let mut calls = BTreeMap::<(u64, u64), ChatCall>::new();
    let mut choices = BTreeMap::<u64, Option<String>>::new();
    let mut response_id: Option<String> = None;
    let mut ended = false;
    let mut event_data = false;
    let mut usage_terminal_choices = HashSet::new();
    for line in response.lines() {
        if line.is_empty() {
            event_data = false;
            continue;
        }
        if line.starts_with(":") {
            continue;
        }
        // Accept one JSON data field per SSE event only; other framing is
        // countable but cannot supply trusted identities.
        if event_data {
            return None;
        }
        event_data = true;
        let line = line.strip_prefix("data:")?.trim();
        if line == "[DONE]" {
            if ended {
                return None;
            }
            ended = true;
            continue;
        }
        if ended {
            return None;
        }
        let value: Value = serde_json::from_str(line).ok()?;
        if value.get("object").and_then(Value::as_str) != Some("chat.completion.chunk") {
            return None;
        }
        let id = value.get("id")?.as_str()?;
        if id.is_empty() || id.len() > 256 || response_id.as_deref().is_some_and(|old| old != id) {
            return None;
        }
        response_id.get_or_insert_with(|| id.to_owned());
        for choice in value.get("choices")?.as_array()? {
            let index = choice.get("index")?.as_u64()?;
            if choices.len() >= MAX_EVENTS && !choices.contains_key(&index) {
                return None;
            }
            let state = choices.entry(index).or_default();
            let delta = choice.get("delta")?.as_object()?;
            if let Some(previous) = state.as_deref() {
                let repeats_terminal = choice.get("finish_reason").and_then(Value::as_str)
                    == Some(previous)
                    && value.get("usage").is_some_and(Value::is_object)
                    && delta.iter().all(|(name, value)| {
                        matches!(name.as_str(), "content" | "reasoning")
                            && (value.is_null() || value.as_str() == Some(""))
                            || name == "role" && value.as_str() == Some("assistant")
                    });
                if repeats_terminal {
                    if !usage_terminal_choices.insert(index) {
                        return None;
                    }
                    continue;
                }
                return None;
            }
            if delta.contains_key("function_call") {
                return None;
            }
            if let Some(values) = delta.get("tool_calls") {
                for value in values.as_array()? {
                    let tool_index = value.get("index")?.as_u64()?;
                    let key = (index, tool_index);
                    if calls.len() >= MAX_EVENTS && !calls.contains_key(&key) {
                        return None;
                    }
                    let call = calls.entry(key).or_default();
                    if let Some(id) = value.get("id") {
                        let id = id.as_str()?;
                        if id.is_empty() || id.len() > 256 || call.id.is_some() {
                            return None;
                        }
                        call.id = Some(id.to_owned());
                    }
                    if let Some(kind) = value.get("type") {
                        if kind.as_str()? != "function" || call.is_function {
                            return None;
                        }
                        call.is_function = true;
                    }
                    if let Some(function) = value.get("function") {
                        let function = function.as_object()?;
                        if let Some(name) = function.get("name") {
                            let name = name.as_str()?;
                            if name.is_empty() || name.len() > 256 || call.name.is_some() {
                                return None;
                            }
                            call.name = Some(name.to_owned());
                        }
                        if let Some(arguments) = function.get("arguments") {
                            let arguments = arguments.as_str()?;
                            if call.arguments.len().checked_add(arguments.len())?
                                > MAX_ARGUMENT_BYTES
                            {
                                return None;
                            }
                            call.arguments.push_str(arguments);
                            call.has_arguments = true;
                        }
                    }
                }
            }
            if let Some(reason) = choice.get("finish_reason").filter(|value| !value.is_null()) {
                let reason = reason.as_str()?;
                if reason.is_empty() {
                    return None;
                }
                *state = Some(reason.to_owned());
            }
        }
    }
    if !ended || choices.is_empty() || choices.values().any(Option::is_none) || calls.is_empty() {
        return None;
    }
    let mut ids = HashSet::new();
    let mut result = BTreeMap::new();
    for (key, call) in calls {
        let id = call.id?;
        let name = call.name?;
        let arguments = serde_json::from_str::<Value>(&call.arguments).ok()?;
        if !call.is_function
            || !call.has_arguments
            || !ids.insert(id.clone())
            || choices.get(&key.0)?.as_deref() != Some("tool_calls")
            || !arguments.is_object()
        {
            return None;
        }
        result.insert(
            key,
            serde_json::json!({"id":id,"type":"function",
            "function":{"name":name,"arguments":arguments}}),
        );
    }
    Some(result)
}

/// Verify each Responses function call across its added, done and final items.
fn complete_responses_stream(response: &str) -> Option<BTreeMap<u64, Value>> {
    let mut added = BTreeMap::new();
    let mut done = BTreeMap::new();
    let mut arguments = BTreeMap::<u64, (String, Option<String>)>::new();
    let mut final_output = None;
    let mut completed = false;
    let mut ended = false;
    let mut event_data = false;
    let mut event_type = None;
    for line in response.lines() {
        if line.is_empty() {
            if event_type.is_some() && !event_data {
                return None;
            }
            event_data = false;
            event_type = None;
            continue;
        }
        if line.starts_with(":") {
            continue;
        }
        if let Some(name) = line.strip_prefix("event:") {
            if event_data || event_type.is_some() || name.trim().is_empty() {
                return None;
            }
            event_type = Some(name.trim());
            continue;
        }
        if event_data {
            return None;
        }
        event_data = true;
        let line = line.strip_prefix("data:")?.trim();
        if line == "[DONE]" {
            if ended || !completed || event_type.is_some() {
                return None;
            }
            ended = true;
            continue;
        }
        if completed || ended {
            return None;
        }
        let value: Value = serde_json::from_str(line).ok()?;
        let kind = value.get("type").and_then(Value::as_str)?;
        if event_type.is_some_and(|name| name != kind) {
            return None;
        }
        match kind {
            "response.output_item.added" | "response.output_item.done" => {
                let item = value.get("item")?;
                if item.get("type").and_then(Value::as_str) != Some("function_call") {
                    if contains_tool_call(item) {
                        return None;
                    }
                    continue;
                }
                let index = value.get("output_index")?.as_u64()?;
                let items = if value.get("type").and_then(Value::as_str)
                    == Some("response.output_item.added")
                {
                    &mut added
                } else {
                    &mut done
                };
                if items.len() >= MAX_EVENTS || items.insert(index, item.clone()).is_some() {
                    return None;
                }
            }
            "response.completed" => {
                completed = true;
                let response = value.get("response")?;
                if response.get("status").and_then(Value::as_str) != Some("completed") {
                    return None;
                }
                let mut output = BTreeMap::new();
                for (index, item) in response.get("output")?.as_array()?.iter().enumerate() {
                    if item.get("type").and_then(Value::as_str) == Some("function_call") {
                        if output.len() >= MAX_EVENTS {
                            return None;
                        }
                        output.insert(index as u64, item.clone());
                    } else if contains_tool_call(item) {
                        return None;
                    }
                }
                final_output = Some(output);
            }
            "response.function_call_arguments.delta" | "response.function_call_arguments.done" => {
                let index = value.get("output_index")?.as_u64()?;
                let item = added.get(&index)?;
                if done.contains_key(&index)
                    || value.get("item_id")?.as_str()? != item.get("id")?.as_str()?
                {
                    return None;
                }
                let state = arguments.entry(index).or_default();
                if state.1.is_some() {
                    return None;
                }
                if kind.ends_with(".delta") {
                    let delta = value.get("delta")?.as_str()?;
                    if state.0.len().saturating_add(delta.len()) > 256 * 1024 * 1024 {
                        return None;
                    }
                    state.0.push_str(delta);
                } else {
                    let final_arguments = value.get("arguments")?.as_str()?;
                    if state.0 != final_arguments {
                        return None;
                    }
                    state.1 = Some(final_arguments.to_owned());
                }
            }
            "response.failed" | "response.incomplete" | "error" => return None,
            event if event.starts_with("response.function_call_arguments.") => return None,
            _ if contains_tool_call(&value) => return None,
            _ => {}
        }
    }
    let output = final_output?;
    if event_type.is_some() && !event_data {
        return None;
    }
    if done != output || added.len() != done.len() {
        return None;
    }
    let mut ids = HashSet::new();
    for (index, item) in &done {
        let initial = added.get(index)?;
        if let Some((_, streamed)) = arguments.get(index)
            && streamed.as_deref() != item.get("arguments").and_then(Value::as_str)
        {
            return None;
        }
        let id = item.get("call_id")?.as_str()?;
        if id.is_empty()
            || id.len() > 256
            || !ids.insert(id)
            || item.get("status").and_then(Value::as_str) != Some("completed")
            || item
                .get("name")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || item.get("arguments").and_then(Value::as_str).is_none()
            || item
                .get("id")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || ["id", "call_id", "name"]
                .iter()
                .any(|field| initial.get(field) != item.get(field))
        {
            return None;
        }
    }
    Some(done)
}

fn contains_tool_call(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().any(contains_tool_call),
        Value::Object(object) => {
            object.contains_key("tool_calls")
                || object.contains_key("function_call")
                || object
                    .get("type")
                    .and_then(Value::as_str)
                    .map(normalize)
                    .as_deref()
                    .is_some_and(is_tool_kind)
                || object.values().any(contains_tool_call)
        }
        _ => false,
    }
}

fn collect_complete_call_identities(value: &Value, counts: &mut HashMap<String, usize>) {
    match value {
        Value::Array(values) => values
            .iter()
            .for_each(|value| collect_complete_call_identities(value, counts)),
        Value::Object(object) => {
            if let Some(values) = object.get("tool_calls").and_then(Value::as_array) {
                for value in values {
                    count_call_identity(value, counts);
                }
            } else if let Some(value) = object.get("function_call") {
                count_call_identity(value, counts);
            } else if object
                .get("type")
                .and_then(Value::as_str)
                .map(normalize)
                .as_deref()
                .is_some_and(is_tool_kind)
            {
                count_call_identity(value, counts);
            } else {
                object
                    .values()
                    .for_each(|value| collect_complete_call_identities(value, counts));
            }
        }
        _ => {}
    }
}

fn count_call_identity(value: &Value, counts: &mut HashMap<String, usize>) {
    if let Some(id) = value
        .get("call_id")
        .or_else(|| value.get("id"))
        .and_then(Value::as_str)
    {
        if counts.len() > MAX_EVENTS {
            return;
        }
        if id.is_empty() || id.len() > 256 {
            counts.insert(INVALID_IDENTITY.into(), 1);
            return;
        }
        *counts.entry(id.to_owned()).or_default() += 1;
    }
}

fn collect(
    value: &Value,
    timestamp: Option<u128>,
    following: (&TimingIndex, usize),
    streamed: bool,
    response_call_ids: &mut HashSet<String>,
    calls: &mut Vec<ToolCall>,
) {
    if calls.len() > MAX_EVENTS {
        return;
    }
    match value {
        Value::Array(values) => {
            for value in values {
                collect(
                    value,
                    timestamp,
                    following,
                    streamed,
                    response_call_ids,
                    calls,
                );
            }
        }
        Value::Object(object) => {
            if let Some(values) = object.get("tool_calls").and_then(Value::as_array) {
                for value in values {
                    record(
                        value,
                        "tool_call",
                        timestamp,
                        following,
                        streamed,
                        response_call_ids,
                        calls,
                    );
                }
                return;
            }
            if let Some(value) = object.get("function_call") {
                record(
                    value,
                    "function_call",
                    timestamp,
                    following,
                    streamed,
                    response_call_ids,
                    calls,
                );
                return;
            }
            let kind = object.get("type").and_then(Value::as_str).map(normalize);
            if kind.as_deref().is_some_and(is_tool_kind) {
                record(
                    value,
                    kind.as_deref().unwrap(),
                    timestamp,
                    following,
                    streamed,
                    response_call_ids,
                    calls,
                );
                return;
            }
            for value in object.values() {
                collect(
                    value,
                    timestamp,
                    following,
                    streamed,
                    response_call_ids,
                    calls,
                );
            }
        }
        _ => {}
    }
}

fn record(
    value: &Value,
    fallback: &str,
    timestamp: Option<u128>,
    following: (&TimingIndex, usize),
    streamed: bool,
    response_call_ids: &mut HashSet<String>,
    calls: &mut Vec<ToolCall>,
) {
    if calls.len() > MAX_EVENTS {
        return;
    }
    let object = value.as_object();
    let function = object.and_then(|object| object.get("function"));
    let name = object
        .and_then(|object| object.get("name").or_else(|| object.get("tool_name")))
        .or_else(|| function.and_then(|value| value.get("name")))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let id = object
        .and_then(|object| object.get("call_id").or_else(|| object.get("id")))
        .and_then(Value::as_str)
        .map(str::to_owned);
    // A delta that carries only `type: tool_call` is not an executable tool
    // invocation. In particular, never turn streaming framing fragments into
    // countable measurements. Providers which omit an id in a complete JSON
    // response are still represented, provided they name the operation.
    let Some(name) = name else { return };
    if streamed && id.is_none() {
        return;
    }
    // SSE deltas often repeat the same id. A complete response must count a
    // provider call once, not once per chunk.
    if streamed
        && id
            .as_ref()
            .is_some_and(|id| !response_call_ids.insert(id.clone()))
    {
        return;
    }
    let arguments = object
        .and_then(|object| {
            object
                .get("arguments")
                .or_else(|| object.get("input"))
                .or_else(|| object.get("parameters"))
        })
        .or_else(|| function.and_then(|value| value.get("arguments")));
    let arguments_present = arguments.is_some();
    let duration = id
        .as_deref()
        .and_then(|id| execution_duration(id, timestamp, following));
    let mut classes = classify(Some(&name), arguments);
    classes.sort();
    classes.dedup();
    calls.push(ToolCall {
        ordinal: calls.len() + 1,
        source: "llmtape.provider_response",
        kind: object
            .and_then(|object| object.get("type"))
            .and_then(Value::as_str)
            .map(normalize)
            .filter(|kind| is_tool_kind(kind))
            .unwrap_or_else(|| fallback.into()),
        name: Some(name),
        id,
        arguments_present,
        response_observed_unix_ms: timestamp,
        execution_duration_ms: duration,
        classes,
    });
}

// Parse each following request once, then look up the earliest later result.
// IDs may repeat across responses; the interaction index preserves that boundary.
struct TimingIndex(HashMap<String, Vec<(usize, u128)>>);

impl TimingIndex {
    fn new(interactions: &[Value]) -> Self {
        let mut result: HashMap<String, Vec<(usize, u128)>> = HashMap::new();
        for (index, interaction) in interactions.iter().enumerate() {
            let Some(time) = interaction
                .pointer("/timing/request_received_unix_ms")
                .and_then(Value::as_u64)
            else {
                continue;
            };
            let Some(request) = interaction.pointer("/request/body").and_then(Value::as_str) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(request) else {
                continue;
            };
            let mut ids = HashSet::new();
            collect_result_ids(&value, &mut ids);
            for id in ids {
                result
                    .entry(id)
                    .or_default()
                    .push((index, u128::from(time)));
            }
        }
        Self(result)
    }
}

fn collect_result_ids(value: &Value, ids: &mut HashSet<String>) {
    match value {
        Value::Array(values) => {
            for value in values {
                collect_result_ids(value, ids);
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                if matches!(key.as_str(), "tool_call_id" | "call_id" | "tool_use_id")
                    && let Some(id) = value.as_str()
                {
                    ids.insert(id.to_owned());
                }
                collect_result_ids(value, ids);
            }
        }
        _ => {}
    }
}

fn execution_duration(
    id: &str,
    timestamp: Option<u128>,
    following: (&TimingIndex, usize),
) -> Option<u128> {
    let start = timestamp?;
    let entries = following.0.0.get(id)?;
    let first = entries.partition_point(|(index, _)| *index <= following.1);
    entries[first..]
        .iter()
        .find_map(|(_, end)| end.checked_sub(start))
}

fn classify(name: Option<&str>, arguments: Option<&Value>) -> Vec<String> {
    let name = name.unwrap_or_default().to_ascii_lowercase();
    let args = arguments
        .map(Value::to_string)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut classes = Vec::new();
    {
        let mut add = |class: &str| classes.push(class.to_owned());
        if name.contains("read")
            || name.contains("view")
            || name.contains("cat")
            || name.contains("list")
        {
            add("filesystem.read");
        }
        if name.contains("write")
            || name.contains("edit")
            || name.contains("patch")
            || name.contains("create")
        {
            add("filesystem.write");
        }
        if name.contains("delete") || name.contains("remove") || name.contains("unlink") {
            add("filesystem.delete");
        }
        if name.contains("move") || name.contains("rename") || name.contains("copy") {
            add("filesystem.move");
        }
        if name.contains("exec")
            || name.contains("shell")
            || name.contains("command")
            || name.contains("terminal")
            || matches!(
                name.as_str(),
                "bash" | "sh" | "zsh" | "fish" | "cmd" | "powershell"
            )
        {
            add("process.execute");
            add("shell.command");
        }
        if name.contains("search") || name.contains("grep") || name.contains("find") {
            add("search.local");
        }
        if name.contains("web")
            || name.contains("browse")
            || name.contains("http")
            || args.contains("http://")
            || args.contains("https://")
        {
            add("network.api");
        }
        if name.contains("download")
            || name.contains("fetch")
            || name.contains("curl")
            || name.contains("wget")
        {
            add("network.download");
        }
        if name.contains("upload") {
            add("network.upload");
        }
        if name.contains("git") || name.contains("commit") || name.contains("diff") {
            add("source_control.read");
        }
        if name.contains("install") || name.contains("package") {
            add("package.install");
        }
        if name.contains("build") || name.contains("compile") {
            add("build");
        }
        if name.contains("test") {
            add("test");
        }
        if name.contains("sql") || name.contains("database") || name.contains("query") {
            add("database.query");
        }
        if name.contains("message") || name.contains("notify") {
            add("communication.message");
        }
        if name.contains("delegate") || name.contains("agent") {
            add("agent.delegate");
        }
    }
    if classes.is_empty() {
        classes.push("other".into());
    }
    classes
}

fn normalize(value: &str) -> String {
    value.to_ascii_lowercase().replace(['-', '.'], "_")
}
fn is_tool_kind(value: &str) -> bool {
    matches!(value, "tool_call" | "tool_use" | "function_call")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_events() -> Vec<Value> {
        let item = serde_json::json!({"type":"function_call", "id":"item-1",
            "call_id":"call-1", "name":"bash", "arguments":"{}", "status":"completed"});
        let mut initial = item.clone();
        initial["status"] = "in_progress".into();
        initial["arguments"] = "".into();
        vec![
            serde_json::json!({"type":"response.output_item.added", "output_index":0, "item":initial}),
            serde_json::json!({"type":"response.output_item.done", "output_index":0, "item":item}),
            serde_json::json!({"type":"response.completed", "response":{"status":"completed", "output":[item]}}),
        ]
    }

    fn tool_free_response_events() -> Vec<Value> {
        let item = serde_json::json!({"type":"message", "id":"message-1", "status":"completed"});
        vec![
            serde_json::json!({"type":"response.output_item.added", "output_index":0, "item":item}),
            serde_json::json!({"type":"response.output_item.done", "output_index":0, "item":item}),
            serde_json::json!({"type":"response.completed", "response":{"status":"completed", "output":[item]}}),
        ]
    }

    fn stream(events: &[Value]) -> String {
        events
            .iter()
            .map(|event| format!("data: {event}\n\n"))
            .collect()
    }

    fn chat_events() -> Vec<Value> {
        let chunk = |delta: Value, finish: Value| {
            serde_json::json!({
                "id":"response-1", "object":"chat.completion.chunk",
                "choices":[{"index":0,"delta":delta,"finish_reason":finish}]
            })
        };
        vec![
            chunk(
                serde_json::json!({"tool_calls":[
                    {"index":0,"id":"call-a","type":"function","function":{"name":"read","arguments":"{"}},
                    {"index":1,"id":"call-b","type":"function","function":{"name":"write","arguments":"{"}}
                ]}),
                Value::Null,
            ),
            chunk(
                serde_json::json!({"tool_calls":[
                    {"index":1,"function":{"arguments":"}"}},
                    {"index":0,"function":{"arguments":"}"}}
                ]}),
                Value::Null,
            ),
            chunk(serde_json::json!({}), "tool_calls".into()),
            serde_json::json!({"id":"response-1", "object":"chat.completion.chunk",
                "choices":[{"index":0,"delta":{"content":"","role":"assistant"},
                    "finish_reason":"tool_calls"}],
                "usage":{"prompt_tokens":10,"completion_tokens":2}}),
        ]
    }

    #[test]
    fn chat_stream_reconstructs_interleaved_calls_for_keyed_join() {
        let body = format!("{}data: [DONE]\n\n", stream(&chat_events()));
        let path = std::env::temp_dir().join(format!(
            "asb-chat-stream-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::write(
            &path,
            serde_json::json!({"response":{"body":body}}).to_string(),
        )
        .unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].id.as_deref(), Some("call-a"));
        assert_eq!(calls[1].id.as_deref(), Some("call-b"));
        assert_eq!(calls[0].name.as_deref(), Some("read"));
        assert_eq!(calls[1].name.as_deref(), Some("write"));
        assert!(!serde_json::to_string(&calls).unwrap().contains("call-a"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn chat_stream_rejects_truncation_ambiguity_and_inconsistent_identity() {
        let original = chat_events();
        let mut cases = vec![
            stream(&original),
            format!("{}data: [DONE]\n\n", stream(&original[..2])),
        ];
        let mut duplicate_id = original.clone();
        duplicate_id[0]["choices"][0]["delta"]["tool_calls"][1]["id"] = "call-a".into();
        cases.push(format!("{}data: [DONE]\n\n", stream(&duplicate_id)));
        let mut conflicting_id = original.clone();
        conflicting_id[1]["choices"][0]["delta"]["tool_calls"][1]["id"] = "other".into();
        cases.push(format!("{}data: [DONE]\n\n", stream(&conflicting_id)));
        let mut response_changed = original.clone();
        response_changed[1]["id"] = "different-response".into();
        cases.push(format!("{}data: [DONE]\n\n", stream(&response_changed)));
        let mut invalid_arguments = original.clone();
        invalid_arguments[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"] =
            "invalid".into();
        cases.push(format!("{}data: [DONE]\n\n", stream(&invalid_arguments)));
        let mut wrong_finish = original.clone();
        wrong_finish[2]["choices"][0]["finish_reason"] = "stop".into();
        cases.push(format!("{}data: [DONE]\n\n", stream(&wrong_finish)));
        cases.push(format!(
            "{}data: not-json\n\ndata: [DONE]\n\n",
            stream(&original)
        ));
        cases.push(format!(
            "{}data: [DONE]\n\ndata: [DONE]\n\n",
            stream(&original)
        ));
        cases.push(format!(
            "{} data: {{}}\n\ndata: [DONE]\n\n",
            stream(&original)
        ));
        cases.push(format!(
            "{}event: hidden\n\ndata: [DONE]\n\n",
            stream(&original)
        ));
        let mut usage_conflict = original.clone();
        usage_conflict[3]["choices"][0]["delta"]["tool_calls"] = serde_json::json!([]);
        cases.push(format!("{}data: [DONE]\n\n", stream(&usage_conflict)));
        let mut usage_finish_conflict = original.clone();
        usage_finish_conflict[3]["choices"][0]["finish_reason"] = "stop".into();
        cases.push(format!(
            "{}data: [DONE]\n\n",
            stream(&usage_finish_conflict)
        ));
        for body in cases {
            assert!(complete_chat_stream(&body).is_none());
            let mut calls = Vec::new();
            collect_response(&body, None, (&TimingIndex(HashMap::new()), 0), &mut calls);
            assert!(calls.iter().all(|call| call.id.is_none()));
        }
    }

    #[test]
    fn complete_tool_free_chat_stream_preserves_other_verified_identities() {
        let valid = format!("{}data: [DONE]\n\n", stream(&chat_events()));
        let empty = serde_json::json!({"id":"answer", "object":"chat.completion.chunk",
            "choices":[{"index":0,"delta":{"content":"done"},"finish_reason":"stop"}]});
        let empty = format!("{}data: [DONE]\n\n", stream(&[empty]));
        assert!(complete_tool_free_chat_stream(&empty));
        for reason in ["tool_calls", "function_call", "unexpected"] {
            let invalid = serde_json::json!({"id":"answer", "object":"chat.completion.chunk",
                "choices":[{"index":0,"delta":{},"finish_reason":reason}]});
            let invalid = format!("{}data: [DONE]\n\n", stream(&[invalid]));
            assert!(!complete_tool_free_chat_stream(&invalid));
        }
        let incomplete = serde_json::json!({"id":"answer", "object":"chat.completion.chunk",
            "choices":[{"index":0,"delta":{},"finish_reason":null}]});
        assert!(!complete_tool_free_chat_stream(&format!(
            "{}data: [DONE]\n\n",
            stream(&[incomplete])
        )));
        let path = std::env::temp_dir().join(format!(
            "asb-chat-no-calls-{}",
            crate::tools::runtime::unique_id()
        ));
        let records = [&valid, &empty]
            .map(|body| serde_json::json!({"response":{"body":body}}).to_string())
            .join("\n");
        std::fs::write(&path, records).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|call| call.id.is_some()));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_responses_stream_invalidates_chat_uniqueness_in_both_orders() {
        let valid = format!("{}data: [DONE]\n\n", stream(&chat_events()));
        let invalid = format!(
            "{} data: {{\"call_id\":\"call-a\"}}\n\n",
            stream(&response_events())
        );
        assert!(complete_responses_stream(&invalid).is_none());
        let path = std::env::temp_dir().join(format!(
            "asb-responses-hidden-id-{}",
            crate::tools::runtime::unique_id()
        ));
        for bodies in [[&valid, &invalid], [&invalid, &valid]] {
            let records = bodies
                .map(|body| serde_json::json!({"response":{"body":body}}).to_string())
                .join("\n");
            std::fs::write(&path, records).unwrap();
            let calls = from_cassette(&path).unwrap();
            assert!(!calls.is_empty());
            assert!(calls.iter().all(|call| call.id.is_none()));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_stream_invalidates_uniqueness_in_both_orders() {
        let valid = format!("{}data: [DONE]\n\n", stream(&chat_events()));
        let hidden = format!(
            "{} data: {{\"id\":\"call-a\"}}\n\ndata: [DONE]\n\n",
            stream(&chat_events())
        );
        let path = std::env::temp_dir().join(format!(
            "asb-chat-hidden-id-{}",
            crate::tools::runtime::unique_id()
        ));
        for bodies in [[&valid, &hidden], [&hidden, &valid]] {
            let records = bodies
                .map(|body| serde_json::json!({"response":{"body":body}}).to_string())
                .join("\n");
            std::fs::write(&path, records).unwrap();
            let calls = from_cassette(&path).unwrap();
            assert!(!calls.is_empty());
            assert!(calls.iter().all(|call| call.id.is_none()));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn duplicate_chat_id_across_responses_remains_unlinked() {
        let body = format!("{}data: [DONE]\n\n", stream(&chat_events()));
        let path = std::env::temp_dir().join(format!(
            "asb-chat-duplicate-{}",
            crate::tools::runtime::unique_id()
        ));
        let record = serde_json::json!({"response":{"body":body}}).to_string();
        std::fs::write(&path, format!("{record}\n{record}\n")).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 4);
        assert!(calls.iter().all(|call| call.id.is_none()));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn responses_stream_links_only_verified_complete_calls() {
        let path = std::env::temp_dir().join(format!(
            "asb-responses-stream-{}",
            crate::tools::runtime::unique_id()
        ));
        let body = stream(&response_events());
        let interaction = serde_json::json!({"response":{"body":body}});
        std::fs::write(&path, interaction.to_string()).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id.as_deref(), Some("call-1"));
        assert_eq!(calls[0].name.as_deref(), Some("bash"));
        assert!(!serde_json::to_string(&calls).unwrap().contains("call-1"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tool_free_responses_stream_preserves_other_verified_identities() {
        let empty = stream(&tool_free_response_events());
        assert_eq!(complete_responses_stream(&empty), Some(BTreeMap::new()));
        let body = stream(&response_events());
        let path = std::env::temp_dir().join(format!(
            "asb-responses-no-tools-{}",
            crate::tools::runtime::unique_id()
        ));
        for bodies in [[&body, &empty], [&empty, &body]] {
            let records = bodies
                .map(|body| serde_json::json!({"response":{"body":body}}).to_string())
                .join("\n");
            std::fs::write(&path, records).unwrap();
            let calls = from_cassette(&path).unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].id.as_deref(), Some("call-1"));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tool_free_responses_stream_rejects_unverified_tool_fragments() {
        let original = tool_free_response_events();
        let mut cases = vec![original[..2].to_vec()];
        for event_type in [
            "response.function_call_arguments.delta",
            "response.function_call_arguments.done",
            "response.function_call_arguments.unknown",
        ] {
            let mut events = original.clone();
            events.insert(
                1,
                serde_json::json!({"type":event_type, "output_index":0,
                "item_id":"hidden", "delta":"{}", "arguments":"{}"}),
            );
            cases.push(events);
        }
        for events in cases {
            assert!(complete_responses_stream(&stream(&events)).is_none());
        }
    }

    #[test]
    fn responses_stream_checks_named_events_and_streamed_arguments() {
        let mut events = response_events();
        events.insert(
            1,
            serde_json::json!({"type":"response.function_call_arguments.delta",
            "output_index":0, "item_id":"item-1", "delta":"{"}),
        );
        events.insert(
            2,
            serde_json::json!({"type":"response.function_call_arguments.delta",
            "output_index":0, "item_id":"item-1", "delta":"}"}),
        );
        events.insert(
            3,
            serde_json::json!({"type":"response.function_call_arguments.done",
            "output_index":0, "item_id":"item-1", "arguments":"{}"}),
        );
        let named = |events: &[Value]| -> String {
            events
                .iter()
                .map(|event| {
                    format!(
                        "event: {}\ndata: {event}\n\n",
                        event["type"].as_str().unwrap()
                    )
                })
                .collect()
        };
        assert!(complete_responses_stream(&named(&events)).is_some());
        assert!(complete_responses_stream(&named(&tool_free_response_events())).is_some());
        let mut cases = Vec::new();
        let mut mismatch = events.clone();
        mismatch[1]["delta"] = "wrong".into();
        cases.push(named(&mismatch));
        let mut mismatch = events.clone();
        mismatch[3]["arguments"] = "wrong".into();
        cases.push(named(&mismatch));
        let mut duplicate = events.clone();
        duplicate.insert(4, events[3].clone());
        cases.push(named(&duplicate));
        let mut missing = events.clone();
        missing.remove(3);
        cases.push(named(&missing));
        let mut wrong_item = events.clone();
        wrong_item[1]["item_id"] = "another".into();
        cases.push(named(&wrong_item));
        cases.push(named(&events).replacen(
            "event: response.output_item.added",
            "event: response.completed",
            1,
        ));
        cases.push(format!("{}event: response.created\n\n", named(&events)));
        for body in cases {
            assert!(complete_responses_stream(&body).is_none());
        }
    }

    #[test]
    #[ignore = "manual retained-evidence check; cassette is read privately from stdin"]
    fn retained_provider_cassette_keeps_verified_call_identities() {
        use std::io::Read;
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text).unwrap();
        let calls = from_cassette_text(&text).expect("cassette must parse");
        let expected = std::env::var("ASB_EXPECTED_TOOL_CALLS")
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert_eq!(calls.len(), expected);
        assert_eq!(
            calls.iter().filter(|call| call.id.is_some()).count(),
            expected
        );
    }

    #[test]
    fn responses_stream_rejects_missing_conflicting_and_unexpected_calls() {
        let original = response_events();
        let mut cases = Vec::new();
        cases.push(original[..2].to_vec());
        let mut mismatched = original.clone();
        mismatched[2]["response"]["output"][0]["arguments"] = "changed".into();
        cases.push(mismatched);
        let mut mismatched_added = original.clone();
        mismatched_added[0]["item"]["call_id"] = "another".into();
        cases.push(mismatched_added);
        let mut duplicate = original.clone();
        duplicate.insert(1, original[0].clone());
        cases.push(duplicate);
        let mut extra = original.clone();
        let mut phantom = original[0].clone();
        phantom["output_index"] = 1.into();
        extra.insert(1, phantom);
        cases.push(extra);
        let mut unexpected = original.clone();
        unexpected.insert(1, serde_json::json!({"type":"unexpected", "item":{"type":"function_call", "call_id":"hidden"}}));
        cases.push(unexpected);
        for events in cases {
            assert!(complete_responses_stream(&stream(&events)).is_none());
            let mut calls = Vec::new();
            collect_response(
                &stream(&events),
                None,
                (&TimingIndex(HashMap::new()), 0),
                &mut calls,
            );
            assert!(calls.iter().all(|call| call.id.is_none()));
        }
        assert!(complete_responses_stream(&(stream(&original) + "data: {invalid}\n")).is_none());
    }

    #[test]
    fn responses_stream_duplicate_identities_across_responses_remain_unlinked() {
        let path = std::env::temp_dir().join(format!(
            "asb-responses-duplicate-{}",
            crate::tools::runtime::unique_id()
        ));
        let body = stream(&response_events());
        let interaction = serde_json::json!({"response":{"body":body}}).to_string();
        std::fs::write(&path, format!("{interaction}\n{interaction}\n")).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|call| call.id.is_none()));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn timing_index_uses_later_matching_results_and_skips_invalid_timestamps() {
        let request = |time: Option<u64>, body: &str| serde_json::json!({"request":{"body":body},"timing":{"request_received_unix_ms":time}});
        let events = vec![
            request(Some(5), r#"{"tool_call_id":"same"}"#),
            request(None, r#"{"tool_call_id":"same"}"#),
            request(Some(9), "invalid"),
            request(Some(8), r#"{"tool_use_id":"same"}"#),
            request(
                Some(25),
                r#"{"nested":[{"call_id":"same"},{"tool_call_id":"other"}]}"#,
            ),
            request(Some(35), r#"{"tool_call_id":"same"}"#),
        ];
        let index = TimingIndex::new(&events);
        assert_eq!(execution_duration("same", Some(10), (&index, 0)), Some(15));
        assert_eq!(execution_duration("same", Some(26), (&index, 4)), Some(9));
        assert_eq!(execution_duration("other", Some(10), (&index, 4)), None);
        assert_eq!(execution_duration("missing", Some(10), (&index, 0)), None);
        assert_eq!(execution_duration("same", None, (&index, 0)), None);
    }

    #[cfg(unix)]
    #[test]
    fn ignores_tool_calls_from_a_symlinked_cassette() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "asb-tool-call-symlink-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("target.jsonl");
        let link = root.join("cassette.jsonl");
        std::fs::write(
            &target,
            r#"{"request":{"body":"{}"},"response":{"body":"{\"type\":\"tool_call\",\"name\":\"bash\"}"}}"#,
        )
        .unwrap();
        symlink(&target, &link).unwrap();
        assert!(from_cassette(&link).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_cassette_does_not_claim_zero_observed_calls() {
        let path = std::env::temp_dir().join(format!(
            "asb-invalid-tool-calls-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::write(&path, "not-json\n").unwrap();
        assert!(from_cassette(&path).is_none());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn extracts_only_provider_response_calls_with_timestamp_duration_and_classes() {
        let root = std::env::temp_dir().join(format!(
            "asb-tool-calls-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tape.jsonl");
        std::fs::write(&path, concat!(
            r#"{"request":{"body":"{}"},"response":{"body":"{\"choices\":[{\"message\":{\"tool_calls\":[{\"id\":\"call-1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"secret\"}}]}}]}"},"timing":{"request_received_unix_ms":100,"response_observed_unix_ms":120}}"#, "\n",
            r#"{"request":{"body":"{\"tool_call_id\":\"call-1\"}"},"response":{"body":"{}"},"timing":{"request_received_unix_ms":170,"response_observed_unix_ms":180}}"#, "\n")).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].response_observed_unix_ms, Some(120));
        assert_eq!(calls[0].execution_duration_ms, Some(50));
        assert!(
            calls[0]
                .classes
                .iter()
                .any(|class| class == "filesystem.read")
        );
        assert!(!serde_json::to_string(&calls).unwrap().contains("secret"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ignores_anonymous_streaming_fragments_and_waits_for_the_matching_result() {
        let root = std::env::temp_dir().join(format!(
            "asb-tool-call-stream-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tape.jsonl");
        std::fs::write(&path, concat!(
            r#"{"request":{"body":"{}"},"response":{"body":"data: {\"type\":\"tool_call\"}\ndata: {\"type\":\"tool_call\",\"id\":\"call-1\",\"name\":\"bash\",\"arguments\":\"{}\"}\n\n"},"timing":{"response_observed_unix_ms":120}}"#, "\n",
            r#"{"request":{"body":"{\"unrelated\":true}"},"response":{"body":"{}"},"timing":{"request_received_unix_ms":140,"response_observed_unix_ms":145}}"#, "\n",
            r#"{"request":{"body":"{\"tool_call_id\":\"call-1\"}"},"response":{"body":"{}"},"timing":{"request_received_unix_ms":170,"response_observed_unix_ms":180}}"#, "\n",
            r#"{"request":{"body":"{}"},"response":{"body":"{\"type\":\"tool_call\",\"name\":\"read\",\"arguments\":\"{}\"}"},"timing":{"response_observed_unix_ms":200}}"#, "\n",
        )).unwrap();

        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name.as_deref(), Some("bash"));
        assert_eq!(calls[0].execution_duration_ms, Some(50));
        assert!(calls[0].classes.contains(&"process.execute".into()));
        assert!(calls[0].classes.contains(&"shell.command".into()));
        assert_eq!(calls[1].name.as_deref(), Some("read"));
        assert_eq!(calls[1].id, None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn duplicate_complete_calls_remain_visible_but_stream_fragments_are_deduplicated() {
        let path = std::env::temp_dir().join(format!(
            "asb-tool-call-duplicates-{}",
            crate::tools::runtime::unique_id()
        ));
        let complete = serde_json::json!({"tool_calls":[
            {"id":"same","function":{"name":"read"}},
            {"id":"same","function":{"name":"write"}}
        ]})
        .to_string();
        let fragment =
            serde_json::json!({"type":"tool_call","id":"stream","name":"read"}).to_string();
        let stream = format!("data: {fragment}\ndata: {fragment}\n");
        let interactions = [complete, stream]
            .map(|body| {
                serde_json::json!({"request":{"body":"{}"},"response":{"body":body}}).to_string()
            })
            .join("\n");
        std::fs::write(&path, interactions).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].id, None);
        assert_eq!(calls[1].id, None);
        assert_eq!(calls[2].id, None);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn identities_ambiguous_across_responses_remain_unlinked_in_both_orders() {
        let path = std::env::temp_dir().join(format!(
            "asb-tool-call-cross-response-{}",
            crate::tools::runtime::unique_id()
        ));
        for duplicate in [
            serde_json::json!({"tool_calls":[{"id":"shared"}]}).to_string(),
            format!(
                "data: {}\n",
                serde_json::json!({"tool_calls":[{"index":0,"id":"shared"}]})
            ),
        ] {
            let named =
                serde_json::json!({"tool_calls":[{"id":"shared","function":{"name":"read"}}]})
                    .to_string();
            for bodies in [
                [named.clone(), duplicate.clone()],
                [duplicate.clone(), named.clone()],
            ] {
                let interactions = bodies
                    .map(|body| {
                        serde_json::json!({"request":{"body":"{}"},"response":{"body":body}})
                            .to_string()
                    })
                    .join("\n");
                std::fs::write(&path, interactions).unwrap();
                let calls = from_cassette(&path).unwrap();
                assert_eq!(calls.len(), 1);
                assert!(calls[0].id.is_none());
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn oversized_or_excessive_identities_disable_links() {
        let path = std::env::temp_dir().join(format!(
            "asb-tool-call-identity-bounds-{}",
            crate::tools::runtime::unique_id()
        ));
        let named = serde_json::json!({"id":"shared","function":{"name":"read"}});
        let excessive = (0..=MAX_EVENTS)
            .map(|index| serde_json::json!({"id":format!("unnamed-{index}")}))
            .collect::<Vec<_>>();
        for extra in [vec![serde_json::json!({"id":"x".repeat(257)})], excessive] {
            let mut values = vec![named.clone()];
            values.extend(extra);
            let body = serde_json::json!({"tool_calls":values}).to_string();
            std::fs::write(
                &path,
                serde_json::json!({"response":{"body":body}}).to_string(),
            )
            .unwrap();
            let calls = from_cassette(&path).unwrap();
            assert_eq!(calls.len(), 1);
            assert!(calls[0].id.is_none());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unreadable_response_disables_identity_links_in_both_orders() {
        let path = std::env::temp_dir().join(format!(
            "asb-tool-call-unreadable-{}",
            crate::tools::runtime::unique_id()
        ));
        let named = serde_json::json!({"response":{"body":serde_json::json!({"tool_calls":[{"id":"shared","function":{"name":"read"}}]}).to_string()}});
        for invalid in [
            serde_json::json!({"response":{}}),
            serde_json::json!({"response":{"body":"data: invalid\n"}}),
        ] {
            for records in [
                [named.clone(), invalid.clone()],
                [invalid.clone(), named.clone()],
            ] {
                std::fs::write(&path, records.map(|record| record.to_string()).join("\n")).unwrap();
                let calls = from_cassette(&path).unwrap();
                assert_eq!(calls.len(), 1);
                assert!(calls[0].id.is_none());
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn incomplete_duplicate_and_indexed_stream_calls_are_never_unique() {
        let path = std::env::temp_dir().join(format!(
            "asb-tool-call-ambiguous-{}",
            crate::tools::runtime::unique_id()
        ));
        let complete = serde_json::json!({"tool_calls":[
            {"id":"ambiguous","function":{"name":"read"}}, {"id":"ambiguous"}
        ]})
        .to_string();
        let stream = format!(
            "data: {}\ndata: {}\n",
            serde_json::json!({"tool_calls":[{"index":0,"id":"duplicate","function":{"name":"read"}}]}),
            serde_json::json!({"tool_calls":[{"index":1,"id":"duplicate","function":{"name":"write"}}]})
        );
        let interactions = [complete, stream]
            .map(|body| {
                serde_json::json!({"request":{"body":"{}"},"response":{"body":body}}).to_string()
            })
            .join("\n");
        std::fs::write(&path, interactions).unwrap();
        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|call| call.id.is_none()));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn overflowing_call_limit_reports_unavailable_instead_of_a_unique_prefix() {
        let path = std::env::temp_dir().join(format!(
            "asb-tool-call-limit-{}",
            crate::tools::runtime::unique_id()
        ));
        let calls = (0..=MAX_EVENTS)
            .map(|index| serde_json::json!({"id":format!("call-{index}"),"function":{"name":"read"}}))
            .collect::<Vec<_>>();
        let response = serde_json::json!({"tool_calls":calls}).to_string();
        let cassette =
            serde_json::json!({"request":{"body":"{}"},"response":{"body":response}}).to_string();
        std::fs::write(&path, cassette).unwrap();
        assert!(from_cassette(&path).is_none());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn counts_reused_normalized_ids_in_distinct_provider_responses() {
        let root = std::env::temp_dir().join(format!(
            "asb-tool-call-response-scope-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tape.jsonl");
        std::fs::write(&path, concat!(
            r#"{"request":{"body":"{}"},"response":{"body":"{\"type\":\"tool_call\",\"id\":\"<asb-call-1>\",\"name\":\"read_file\",\"arguments\":\"{}\"}"},"timing":{"response_observed_unix_ms":120}}"#, "\n",
            r#"{"request":{"body":"{}"},"response":{"body":"{\"type\":\"tool_call\",\"id\":\"<asb-call-1>\",\"name\":\"write_file\",\"arguments\":\"{}\"}"},"timing":{"response_observed_unix_ms":140}}"#, "\n",
        )).unwrap();

        let calls = from_cassette(&path).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name.as_deref(), Some("read_file"));
        assert_eq!(calls[1].name.as_deref(), Some("write_file"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
