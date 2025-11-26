"""CLI interface for PickAxe."""
import io
import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

from .analyzer import NetFlowAnalyzer, AnalysisResult


# Fix Windows console encoding issues
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

console = Console()


def get_score_color(score: float) -> str:
    """Return color based on coherency score (higher = better/greener)."""
    if score >= 70:
        return "green"
    elif score >= 50:
        return "cyan"
    elif score >= 25:
        return "yellow"
    return "red"


def get_severity_indicator(severity: float) -> str:
    """Return severity indicator."""
    if severity >= 0.7:
        return "[red]●●●[/red]"
    elif severity >= 0.4:
        return "[yellow]●●○[/yellow]"
    return "[green]●○○[/green]"


def render_result(result: AnalysisResult, verbose: bool = False) -> None:
    """Render analysis result to console."""
    score_color = get_score_color(result.coherency_score)

    verdict = result.to_dict()["verdict"]
    console.print()
    console.print(Panel(
        f"[bold {score_color}]Coherency Score: {result.coherency_score:.1f}/100[/bold {score_color}]\n\n"
        f"[{score_color}]{verdict}[/{score_color}]\n\n"
        f"Confidence: [bold]{result.confidence.upper()}[/bold]",
        title="[bold white]PickAxe Analysis[/bold white]",
        subtitle=f"[dim]NetFlow Structural Coherency Analyzer[/dim]",
        box=box.DOUBLE,
    ))

    # Category breakdown table
    console.print()
    table = Table(
        title="Category Breakdown",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Category", style="white")
    table.add_column("Score", justify="center")
    table.add_column("Anomalies", justify="center")
    table.add_column("Top Concern", style="dim")

    for cat in sorted(result.categories, key=lambda c: c.normalized_score):
        cat_color = get_score_color(cat.normalized_score)
        top_flag = cat.flags[0].name if cat.flags else "-"
        table.add_row(
            cat.name,
            f"[{cat_color}]{cat.normalized_score:.0f}%[/{cat_color}]",
            str(len(cat.flags)),
            top_flag[:40] + "..." if len(top_flag) > 40 else top_flag,
        )

    console.print(table)

    # Detailed flags
    if verbose:
        console.print()
        console.print("[bold]Detected Anomalies:[/bold]")
        console.print()

        for cat in result.categories:
            if not cat.flags:
                continue

            console.print(f"[bold cyan]{cat.name}[/bold cyan]")
            for flag in cat.flags:
                console.print(f"  {get_severity_indicator(flag.severity)} [white]{flag.name}[/white]")
                console.print(f"     [dim]{flag.description}[/dim]")
                if flag.evidence:
                    for ev in flag.evidence[:3]:
                        console.print(f"     [dim italic]→ {ev}[/dim italic]")
            console.print()

    # Summary
    console.print()
    console.print(Panel(
        result.summary,
        title="[bold]Summary[/bold]",
        box=box.ROUNDED,
        padding=(1, 2),
    ))


@click.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("-v", "--verbose", is_flag=True, help="Show detailed anomaly information")
@click.option("-j", "--json", "output_json", is_flag=True, help="Output as JSON")
@click.option("-q", "--quiet", is_flag=True, help="Only output the score (for scripting)")
def main(path: str, verbose: bool, output_json: bool, quiet: bool) -> None:
    """
    PickAxe - NetFlow Structural Coherency Analyzer

    Analyzes NetFlow CSV exports to detect synthetic/honeypot network traffic
    by examining structural patterns that distinguish real networks from generated data.

    PATH should be a CSV file with columns: src_ip, dst_ip, src_port, dst_port,
    protocol, bytes, packets, timestamp

    \b
    Score Interpretation (Coherency Score):
      70-100: Likely organic traffic
      50-69:  Suspicious - mixed signals
      25-49:  Probable synthetic
      0-24:   Highly likely synthetic/honeypot
    """
    target = Path(path)
    analyzer = NetFlowAnalyzer()

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            if not quiet and not output_json:
                progress.add_task("Loading NetFlow data...", total=None)

            analyzer.load_csv(target)

            if not quiet and not output_json:
                progress.add_task(f"Analyzing {analyzer.flow_count:,} flows...", total=None)

            result = analyzer.analyze()

    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}")
        raise SystemExit(1)

    # Output based on format
    if quiet:
        print(f"{result.coherency_score:.1f}")
    elif output_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        render_result(result, verbose)


if __name__ == "__main__":
    main()
