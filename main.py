import sys
import os
import pandas as pd
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, IntPrompt, Confirm
from rich import box

from vlsm_engine import calculate_vlsm, get_network_summary
from cisco_generator import generate_cisco_config, generate_juniper_config, generate_mikrotik_config, generate_acl_config
from ai_assistant import ask_ai, format_context_for_ai

console = Console()


def print_banner():
    console.print(Panel.fit(
        "[bold cyan]SubnetMaster AI[/bold cyan]\n"
        "[dim]Network Adminlər üçün AI-Dəstəkli VLSM Aləti[/dim]",
        border_style="cyan"
    ))


def print_results_table(results: list):
    table = Table(
        title="📊 VLSM Şəbəkə Planı",
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold magenta"
    )

    table.add_column("Şöbə", style="bold yellow")
    table.add_column("Tələb/Mövcud", justify="center")
    table.add_column("Network ID", style="green")
    table.add_column("Prefiks", justify="center")
    table.add_column("Gateway", style="cyan")
    table.add_column("Broadcast", style="red")
    table.add_column("İsraf IP", justify="center")

    for r in results:
        waste_color = "green" if r["wasted_ips"] < 10 else "yellow" if r["wasted_ips"] < 50 else "red"
        table.add_row(
            r["department"],
            f"{r['required']} / {r['usable']}",
            r["network_id"],
            f"{r['prefix']}",
            r["gateway"],
            r["broadcast"],
            f"[{waste_color}]{r['wasted_ips']}[/{waste_color}]"
        )

    console.print(table)


def print_summary(summary: dict):
    color = "green" if summary["used_percent"] < 80 else "yellow" if summary["used_percent"] < 95 else "red"
    console.print(Panel(
        f"[bold]Əsas Şəbəkə:[/bold] {summary['base_network']}\n"
        f"[bold]Mövcud IP:[/bold]   {summary['total_available']}\n"
        f"[bold]Ayrılan IP:[/bold]  {summary['total_allocated']}\n"
        f"[bold]Qalan IP:[/bold]    {summary['remaining_ips']}\n"
        f"[bold]İstifadə:[/bold]    [{color}]{summary['used_percent']}%[/{color}]",
        title="📈 Xülasə",
        border_style="blue"
    ))


def get_departments() -> dict:
    departments = {}
    console.print("\n[bold yellow]Şöbələri daxil edin. Bitirmək üçün boş buraxın.[/bold yellow]")

    while True:
        dep_name = Prompt.ask("\n[cyan]Şöbə adı[/cyan]", default="").strip()
        if not dep_name:
            if not departments:
                console.print("[red]Ən azı 1 şöbə daxil etməlisiniz![/red]")
                continue
            break

        try:
            host_count = IntPrompt.ask(f"[cyan]{dep_name}[/cyan] üçün host sayı")
            if host_count < 1:
                console.print("[red]Host sayı ən azı 1 olmalıdır![/red]")
                continue
            departments[dep_name] = host_count
            console.print(f"[green]✓[/green] {dep_name}: {host_count} host əlavə edildi.")
        except Exception:
            console.print("[red]Xəta: Rəqəm daxil edin.[/red]")

    return departments


def export_to_excel(results: list, summary: dict, filename: str = "exports/Subnet_Plani.xlsx"):
    os.makedirs("exports", exist_ok=True)

    clean = []
    for r in results:
        clean.append({
            "Şöbə": r["department"],
            "Tələb Olunan Host": r["required"],
            "Mövcud Host": r["usable"],
            "Network ID": r["network_id"],
            "Prefiks": f"{r['prefix']}",
            "Subnet Mask": r["subnet_mask"],
            "Wildcard Mask": r["wildcard"],
            "Gateway": r["gateway"],
            "Son Host": r["last_host"],
            "Broadcast": r["broadcast"],
            "Ümumi IP": r["total_ips"],
            "İsraf IP": r["wasted_ips"],
        })

    df = pd.DataFrame(clean)
    df.to_excel(filename, index=False)
    return filename


def save_cisco_config(cisco_text: str, filename: str = "exports/cisco_config.txt"):
    os.makedirs("exports", exist_ok=True)
    with open(filename, "w", encoding="utf-8") as f:
        f.write(cisco_text)
    return filename


def main():
    print_banner()

    base_net = Prompt.ask(
        "\n[bold]Əsas IP şəbəkəsi[/bold]",
        default="172.16.0.0/16"
    ).strip()

    departments = get_departments()

    console.print("\n[bold cyan]⚙ Hesablamalar aparılır...[/bold cyan]")
    results, error = calculate_vlsm(base_net, departments)

    if error:
        console.print(f"\n[bold red]XƏTA: {error}[/bold red]")
        sys.exit(1)

    print_results_table(results)
    summary = get_network_summary(base_net, results)
    print_summary(summary)

    if Confirm.ask("\n[cyan]Cisco konfiqurasiyasını görmək istəyirsiniz?[/cyan]"):
        cisco = generate_cisco_config(results)
        acl = generate_acl_config(results)
        console.print(Panel(cisco + "\n\n" + acl, title="🔧 Cisco IOS Konfiqurasiyası", border_style="green"))
        cisco_file = save_cisco_config(cisco + "\n\n" + acl)
        console.print(f"[green]✓ Cisco konfiqurasiyası saxlanıldı: {cisco_file}[/green]")

    if Confirm.ask("\n[cyan]Juniper konfiqurasiyasını görmək istəyirsiniz?[/cyan]"):
        juniper = generate_juniper_config(results)
        console.print(Panel(juniper, title="🟠 Juniper JunOS Konfiqurasiyası", border_style="yellow"))
        juniper_file = save_cisco_config(juniper, "exports/juniper_config.txt")
        console.print(f"[green]✓ Juniper konfiqurasiyası saxlanıldı: {juniper_file}[/green]")

    if Confirm.ask("\n[cyan]MikroTik konfiqurasiyasını görmək istəyirsiniz?[/cyan]"):
        mikrotik = generate_mikrotik_config(results)
        console.print(Panel(mikrotik, title="🟦 MikroTik RouterOS Konfiqurasiyası", border_style="blue"))
        mikrotik_file = save_cisco_config(mikrotik, "exports/mikrotik_config.txt")
        console.print(f"[green]✓ MikroTik konfiqurasiyası saxlanıldı: {mikrotik_file}[/green]")

    if Confirm.ask("\n[cyan]Excel hesabatı yaratmaq istəyirsiniz?[/cyan]"):
        excel_file = export_to_excel(results, summary)
        console.print(f"[green]✓ Excel hesabatı saxlanıldı: {excel_file}[/green]")

    if Confirm.ask("\n[cyan]AI Assistantdan sual soruşmaq istəyirsiniz?[/cyan]"):
        context = format_context_for_ai(results)
        console.print("[dim]Çıxmaq üçün 'exit' yazın.[/dim]")

        while True:
            question = Prompt.ask("\n[bold yellow]Sualınız[/bold yellow]").strip()
            if question.lower() in ("exit", "çıx", "q"):
                break
            if not question:
                continue

            console.print("[dim]AI düşünür...[/dim]")
            answer = ask_ai(question, context)
            console.print(Panel(answer, title="🤖 AI Cavabı", border_style="magenta"))

    console.print("\n[bold green]✅ SubnetMaster AI tamamlandı. Uğurlar![/bold green]\n")


if __name__ == "__main__":
    main()