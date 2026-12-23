use aegix_proc::{execute_process, execute_process_raw, ProcessOptions};
use std::time::Duration;

#[tokio::test]
async fn test_successful_command_execution() {
    let options = ProcessOptions::new("echo", vec!["hello".to_string(), "aegix".to_string()]);
    let output = execute_process(options).await.expect("Execution failed");

    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.contains("hello aegix"));
    assert!(!output.truncated);
    assert!(output.is_success());
}

#[tokio::test]
async fn test_failing_command_exit_code() {
    let options = ProcessOptions::new("sh", vec!["-c".to_string(), "exit 42".to_string()]);
    let output = execute_process(options).await.expect("Execution failed");

    assert_eq!(output.exit_code, Some(42));
    assert!(!output.is_success());
}

#[tokio::test]
async fn test_command_timeout_cancellation() {
    let mut options = ProcessOptions::new("sleep", vec!["10".to_string()]);
    options.timeout_duration = Duration::from_millis(300);

    let result = execute_process(options).await;
    assert!(result.is_err());
    match result {
        Err(aegix_core::AegixError::Process(aegix_core::ProcessError::Timeout {
            command, ..
        })) => {
            assert_eq!(command, "sleep");
        }
        other => panic!("Expected ProcessError::Timeout, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_bounded_output_truncation() {
    // Generate 1000 lines of text
    let mut options = ProcessOptions::new(
        "sh",
        vec![
            "-c".to_string(),
            "for i in $(seq 1 1000); do echo \"Aegix line $i\"; done".to_string(),
        ],
    );
    // Limit to 200 bytes
    options.max_output_bytes = 200;

    let output = execute_process(options).await.expect("Execution failed");
    assert!(output.truncated);
    assert!(output.stdout.len() <= 200);
}

#[tokio::test]
async fn test_environment_variables_passed_to_child() {
    let options = ProcessOptions::new(
        "sh",
        vec!["-c".to_string(), "echo $CYBER_CUSTOM_TOKEN".to_string()],
    )
    .with_env("CYBER_CUSTOM_TOKEN", "cg_secret_payload_9988");

    let output = execute_process(options).await.expect("Execution failed");
    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.contains("cg_secret_payload_9988"));
}

#[tokio::test]
async fn test_stderr_capture_and_separation() {
    let options = ProcessOptions::new(
        "sh",
        vec![
            "-c".to_string(),
            "echo 'to-stdout'; echo 'to-stderr' >&2".to_string(),
        ],
    );

    let output = execute_process(options).await.expect("Execution failed");
    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.contains("to-stdout"));
    assert!(output.stderr.contains("to-stderr"));
}

#[tokio::test]
async fn test_nonexistent_command_returns_execution_failed() {
    let options = ProcessOptions::new("nonexistent_binary_xyz_123", vec![]);
    let result = execute_process(options).await;
    assert!(result.is_err());
    match result {
        Err(aegix_core::AegixError::Process(aegix_core::ProcessError::ExecutionFailed {
            command,
            ..
        })) => {
            assert_eq!(command, "nonexistent_binary_xyz_123");
        }
        other => panic!("Expected ProcessError::ExecutionFailed, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_parallel_supervisor_execution() {
    let mut handles = Vec::new();
    for i in 0..8 {
        let handle = tokio::spawn(async move {
            let options = ProcessOptions::new("echo", vec![format!("task_{}", i)]);
            let output = execute_process(options).await.expect("Task failed");
            assert!(output.stdout.contains(&format!("task_{}", i)));
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.await.expect("Join failed");
    }
}

#[tokio::test]
async fn test_ambient_secrets_are_not_inherited() {
    std::env::set_var("AEGIX_H7_SECRET", "must-not-leak");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "must-not-leak-either");

    let options = ProcessOptions::new(
        "sh",
        vec![
            "-c".to_string(),
            "echo \"${AEGIX_H7_SECRET:-missing}:${AWS_SECRET_ACCESS_KEY:-missing}:${PATH:+path-set}\""
                .to_string(),
        ],
    );

    let output = execute_process(options).await.expect("Execution failed");

    std::env::remove_var("AEGIX_H7_SECRET");
    std::env::remove_var("AWS_SECRET_ACCESS_KEY");

    assert_eq!(output.exit_code, Some(0));
    assert!(
        output.stdout.contains("missing:missing:path-set"),
        "ambient secrets leaked into subprocess: {}",
        output.stdout
    );
}

#[tokio::test]
async fn test_raw_output_preserves_invalid_utf8_bytes() {
    let options = ProcessOptions::new(
        "sh",
        vec![
            "-c".to_string(),
            "printf '\\377\\376\\375\\374'".to_string(),
        ],
    )
    .with_max_output(4);

    let output = execute_process_raw(options)
        .await
        .expect("Raw execution failed");

    assert_eq!(output.exit_code, Some(0));
    assert!(!output.truncated);
    assert_eq!(output.stdout, vec![0xff, 0xfe, 0xfd, 0xfc]);
}

#[tokio::test]
async fn test_os_env_var_passed_to_child() {
    let options = ProcessOptions::new(
        "sh",
        vec![
            "-c".to_string(),
            "printf '%s' \"$AEGIX_OS_ENV\"".to_string(),
        ],
    )
    .with_env_os("AEGIX_OS_ENV", "os-env-value");

    let output = execute_process_raw(options)
        .await
        .expect("Raw execution failed");

    assert_eq!(output.exit_code, Some(0));
    assert_eq!(output.stdout, b"os-env-value");
}

#[tokio::test]
async fn test_child_stdin_is_dev_null() {
    let options = ProcessOptions::new("cat", vec![]).with_timeout(Duration::from_secs(2));
    let output = execute_process(options).await.expect("cat should see EOF");
    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn test_combined_stdout_stderr_respects_max_output_bytes() {
    let options = ProcessOptions::new(
        "sh",
        vec![
            "-c".to_string(),
            "head -c 500 /dev/zero | tr '\\0' a; head -c 500 /dev/zero | tr '\\0' b >&2"
                .to_string(),
        ],
    )
    .with_max_output(200);

    let output = execute_process_raw(options)
        .await
        .expect("combined cap execution");
    assert!(output.truncated);
    assert!(
        output.stdout.len() + output.stderr.len() <= 200,
        "combined output exceeded cap: {} + {}",
        output.stdout.len(),
        output.stderr.len()
    );
}

#[tokio::test]
async fn test_subsecond_timeout_reports_one_second() {
    let options = ProcessOptions::new("sleep", vec!["10".to_string()])
        .with_timeout(Duration::from_millis(200));

    match execute_process(options).await {
        Err(aegix_core::AegixError::Process(aegix_core::ProcessError::Timeout {
            duration_secs,
            ..
        })) => assert_eq!(duration_secs, 1),
        other => panic!("Expected Timeout(1), got: {other:?}"),
    }
}
