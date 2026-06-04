import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple

class PortScanner:
    def __init__(self, target: str, timeout: float = 0.5, max_workers: int = 50):
        """
        Inicializa o scanner de portas
        
        Args:
            target: Endereço IP ou hostname do alvo
            timeout: Tempo máximo de espera por porta (em segundos)
            max_workers: Número máximo de threads para escaneamento paralelo
        """
        self.target = target
        self.timeout = timeout
        self.max_workers = max_workers
        self.results = []
        
    def resolve_target(self) -> str:
        """Resolve hostname para IP, retorna IP se já for IP"""
        try:
            # Se for IP, retorna direto
            socket.inet_aton(self.target)
            return self.target
        except socket.error:
            # Se for hostname, resolve
            try:
                return socket.gethostbyname(self.target)
            except socket.gaierror:
                raise ValueError(f"Não foi possível resolver o endereço: {self.target}")
    
    def scan_port(self, port: int) -> Tuple[int, bool, str]:
        """
        Escaneia uma porta específica
        
        Returns:
            Tupla (porta, aberta, serviço)
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.target, port))
                
                if result == 0:
                    try:
                        service = socket.getservbyport(port)
                    except (OSError, socket.error):
                        service = "Desconhecido"
                    return (port, True, service)
                return (port, False, "")
                
        except socket.error as e:
            return (port, False, f"Erro: {str(e)}")
    
    def scan_range(self, start_port: int = 1, end_port: int = 1024) -> List[Tuple[int, str]]:
        """
        Escaneia um intervalo de portas usando threads
        
        Args:
            start_port: Porta inicial (padrão: 1)
            end_port: Porta final (padrão: 1024)
            
        Returns:
            Lista de tuplas (porta, serviço) para portas abertas
        """
        open_ports = []
        
        print(f"\n{'='*60}")
        print(f"Escaneando {self.target}")
        print(f"Portas: {start_port} - {end_port}")
        print(f"Timeout: {self.timeout}s | Threads: {self.max_workers}")
        print(f"{'='*60}")
        
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submete todas as tarefas de escaneamento
            future_to_port = {
                executor.submit(self.scan_port, port): port 
                for port in range(start_port, end_port + 1)
            }
            
            # Processa resultados conforme completam
            for i, future in enumerate(as_completed(future_to_port), 1):
                port, is_open, service = future.result()
                
                # Barra de progresso simples
                if i % 50 == 0 or i == (end_port - start_port + 1):
                    progress = (i / (end_port - start_port + 1)) * 100
                    print(f"\rProgresso: {progress:.1f}% ({i}/{end_port - start_port + 1})", end="")
                
                if is_open:
                    open_ports.append((port, service))
                    print(f"\n[+] Porta {port} aberta - Serviço: {service}")
        
        elapsed_time = time.time() - start_time
        
        print(f"\n{'='*60}")
        print(f"Escaneamento concluído em {elapsed_time:.2f} segundos")
        print(f"Portas abertas encontradas: {len(open_ports)}")
        print(f"{'='*60}")
        
        return open_ports
    
    def scan_common_ports(self) -> List[Tuple[int, str]]:
        """Escaneia portas comuns"""
        common_ports = [
            21,    # FTP
            22,    # SSH
            23,    # Telnet
            25,    # SMTP
            53,    # DNS
            80,    # HTTP
            110,   # POP3
            143,   # IMAP
            443,   # HTTPS
            445,   # SMB
            3306,  # MySQL
            3389,  # RDP
            5432,  # PostgreSQL
            5900,  # VNC
            8080   # HTTP Proxy
        ]
        
        print(f"\n{'='*60}")
        print(f"Escaneando portas comuns em {self.target}")
        print(f"{'='*60}")
        
        open_ports = []
        
        for port in common_ports:
            port_result = self.scan_port(port)
            if port_result[1]:  # Se porta aberta
                open_ports.append((port_result[0], port_result[2]))
                print(f"[+] Porta {port} aberta - Serviço: {port_result[2]}")
        
        return open_ports

def main():
    """Função principal com menu interativo"""
    print("=== Scanner de Portas Avançado ===")
    
    # Validação do alvo
    while True:
        target = input("\nDigite o endereço alvo (IP ou hostname): ").strip()
        
        # Validação básica
        if not target:
            print("Erro: Endereço não pode estar vazio!")
            continue
            
        try:
            scanner = PortScanner(target)
            resolved_ip = scanner.resolve_target()
            print(f"Alvo resolvido para: {resolved_ip}")
            break
        except ValueError as e:
            print(f"Erro: {e}")
            print("Tente novamente (ex: 192.168.1.1 ou google.com)")
    
    # Menu de opções
    print("\n" + "="*60)
    print("OPÇÕES DE ESCANEAMENTO:")
    print("1. Escanear portas comuns (rápido)")
    print("2. Escanear intervalo personalizado")
    print("3. Escanear todas as portas (1-65535) - LENTO!")
    print("4. Sair")
    print("="*60)
    
    while True:
        try:
            choice = input("\nEscolha uma opção (1-4): ").strip()
            
            if choice == "1":
                scanner.scan_common_ports()
                
            elif choice == "2":
                try:
                    start = int(input("Porta inicial (1-65535): "))
                    end = int(input("Porta final (1-65535): "))
                    
                    if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                        # Limitar a um máximo razoável
                        if (end - start) > 10000:
                            confirm = input(f"⚠️  Você está prestes a escanear {end-start+1} portas. Continuar? (s/n): ")
                            if confirm.lower() != 's':
                                continue
                        
                        scanner.scan_range(start, min(end, 65535))
                    else:
                        print("Erro: Intervalo de portas inválido!")
                        
                except ValueError:
                    print("Erro: Digite números válidos!")
                    
            elif choice == "3":
                confirm = input("⚠️  ATENÇÃO: Escanear todas as portas pode levar MUITO tempo. Continuar? (s/n): ")
                if confirm.lower() == 's':
                    scanner.scan_range(1, 1000)  # Limitado para exemplo
                    # Para todas as portas: scanner.scan_range(1, 65535)
                    
            elif choice == "4":
                print("Encerrando scanner...")
                break
                
            else:
                print("Opção inválida! Escolha 1-4")
                
        except KeyboardInterrupt:
            print("\n\nEscaneamento interrompido pelo usuário.")
            break
        except Exception as e:
            print(f"Erro inesperado: {e}")

if __name__ == "__main__":
    # Aviso de uso ético
    print("⚠️  AVISO LEGAL:")
    print("Use este scanner apenas em sistemas que você possui permissão para testar.")
    print("Escaneamento não autorizado é ilegal em muitos países.")
    print("="*60)
    
    main()