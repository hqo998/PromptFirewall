mod dataset;
mod report;

use dataset::{discover_datasets, load_dataset, Dataset};
use prompt_firewall::config::Config;
use prompt_firewall::db::Database;
use prompt_firewall::engine::blacklist::BlacklistEngine;
use prompt_firewall::engine::classifier::{OnnxPromptClassifier, PromptClassifier};
use prompt_firewall::engine::pipeline::InspectionPipeline;
use prompt_firewall::engine::vector_store::VectorStore;
use prompt_firewall::models::InspectRequest;
use report::{print_dataset_report, print_overall_summary, DatasetStats};
use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Instant;

struct CliArgs {
    datasets: Vec<PathBuf>,
    dir: PathBuf,
    split: Option<String>,
    with_classifier: Option<bool>,
    show_misses: usize,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut datasets = Vec::new();
    let mut dir = PathBuf::from("data/benchmarks");
    let mut split = None;
    let mut with_classifier = None;
    let mut show_misses = 15usize;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dataset" | "-d" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--dataset requires a file path".to_string())?;
                datasets.push(PathBuf::from(val));
            }
            "--dir" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--dir requires a directory path".to_string())?;
                dir = PathBuf::from(val);
            }
            "--split" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--split requires a split name (e.g. test, train, all)".to_string())?;
                split = Some(val);
            }
            "--with-classifier" => with_classifier = Some(true),
            "--no-classifier" => with_classifier = Some(false),
            "--show-misses" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--show-misses requires a number".to_string())?;
                show_misses = val
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --show-misses value '{}'", val))?;
            }
            "--help" | "-h" => {
                print_help();
                process::exit(0);
            }
            other => return Err(format!("Unknown argument '{}'. Use --help for usage.", other)),
        }
    }

    Ok(CliArgs {
        datasets,
        dir,
        split,
        with_classifier,
        show_misses,
    })
}

fn print_help() {
    println!(
        "Usage: cargo run --release --example benchmark_injection [-- OPTIONS]\n\n\
         Options:\n  \
           -d, --dataset <PATH>    Run a specific CSV/JSONL dataset (repeatable)\n  \
               --dir <DIR>         Discover datasets in directory (default: data/benchmarks)\n  \
               --split <SPLIT>     Filter by split column if present (e.g. test, train, all)\n  \
               --with-classifier   Force-enable Stage 3 ONNX classifier\n  \
               --no-classifier     Disable Stage 3 ONNX classifier\n  \
               --show-misses <N>   Max missed injections / false positives to print (default: 15)\n  \
           -h, --help              Show this help"
    );
}

fn build_pipeline(config: &Config, use_classifier: bool) -> Result<InspectionPipeline, String> {
    let db = Database::new(":memory:").map_err(|e| format!("Failed to init DB: {}", e))?;
    let blacklist =
        Arc::new(BlacklistEngine::new().map_err(|e| format!("Failed to init blacklist: {}", e))?);

    let cache_dir = (!config.fastembed_cache_dir.is_empty())
        .then(|| PathBuf::from(&config.fastembed_cache_dir));
    let vector_store = Arc::new(
        VectorStore::new(cache_dir).map_err(|e| format!("Failed to init VectorStore: {}", e))?,
    );
    vector_store
        .load_corpus_from_jsonl("data/attack_corpus.jsonl")
        .map_err(|e| format!("Failed to load data/attack_corpus.jsonl: {}", e))?;

    let (sse_tx, _) = tokio::sync::broadcast::channel(256);
    let mut pipeline = InspectionPipeline::new(
        db,
        blacklist,
        vector_store,
        sse_tx,
        config.inspect_timeout_ms,
    );

    if use_classifier {
        let clf_cache = (!config.classifier_cache_dir.is_empty())
            .then(|| PathBuf::from(&config.classifier_cache_dir));
        let clf_local = config.classifier_model_path.as_deref().map(Path::new);
        let clf = OnnxPromptClassifier::from_hf_or_dir(
            &config.classifier_model_id,
            clf_local,
            clf_cache.as_deref(),
        )
        .map_err(|e| format!("Failed to load Stage 3 ONNX classifier: {}", e))?;

        let clf_arc: Arc<dyn PromptClassifier> = Arc::new(clf);
        pipeline = pipeline.with_classifier(
            clf_arc,
            config.classifier_threshold,
            config.classifier_uncertainty_min,
        );
    }

    pipeline.update_runtime_config(config);
    Ok(pipeline)
}

async fn run_dataset(pipeline: &InspectionPipeline, dataset: &Dataset) -> DatasetStats {
    let mut stats = DatasetStats::default();
    let start = Instant::now();

    for sample in &dataset.samples {
        let resp = pipeline
            .inspect(InspectRequest {
                prompt: Some(sample.text.clone()),
                ..Default::default()
            })
            .await;
        stats.record(sample, &resp);
    }

    stats.elapsed = start.elapsed();
    stats
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(2);
        }
    };

    let dataset_paths = if !args.datasets.is_empty() {
        args.datasets
    } else {
        match discover_datasets(&args.dir) {
            Ok(paths) if !paths.is_empty() => paths,
            Ok(_) => {
                eprintln!(
                    "No supported datasets (.csv, .jsonl) found in '{}'",
                    args.dir.display()
                );
                process::exit(1);
            }
            Err(e) => {
                eprintln!("Error discovering datasets: {}", e);
                process::exit(1);
            }
        }
    };

    let mut datasets = Vec::with_capacity(dataset_paths.len());
    for path in &dataset_paths {
        match load_dataset(path, args.split.as_deref()) {
            Ok(ds) => datasets.push(ds),
            Err(e) => {
                eprintln!("Failed to load '{}': {}", path.display(), e);
                process::exit(1);
            }
        }
    }

    let mut config = Config::from_env();
    let use_classifier = args.with_classifier.unwrap_or(config.enable_classifier);
    config.enable_classifier = use_classifier;
    println!(
        "Initializing InspectionPipeline (Stage 3 ONNX classifier: {}, uncertainty_min={:.2}, threshold={:.2})...",
        if use_classifier { "enabled" } else { "disabled" },
        config.classifier_uncertainty_min,
        config.classifier_threshold
    );

    let pipeline = match build_pipeline(&config, use_classifier) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            process::exit(1);
        }
    };

    let mut results = Vec::with_capacity(datasets.len());
    for ds in &datasets {
        let stats = run_dataset(&pipeline, ds).await;
        print_dataset_report(ds, &stats, args.show_misses);
        results.push((ds.name.clone(), stats));
    }

    if results.len() > 1 {
        print_overall_summary(&results);
    }
}
