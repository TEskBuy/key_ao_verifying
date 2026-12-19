from .base import ProviderUnavailable, RegistryLookup

# Registos FICTICIOS, apenas para ambiente de testes. Numeros claramente falsos.
_SANDBOX_RECORDS = {
    "000000001LA001": {"name": "UTILIZADOR TESTE UM", "birth_date": "1990-01-01",
                       "father_name": "PAI TESTE UM", "mother_name": "MAE TESTE UM"},
    "000000002LA002": {"name": "UTILIZADORA TESTE DOIS", "birth_date": "1985-06-15",
                       "father_name": "PAI TESTE DOIS", "mother_name": "MAE TESTE DOIS"},
}


class SandboxRegistry:
    """Dados ficticios. Resultados marcados official=False em todas as respostas."""
    def lookup(self, bi_number: str) -> RegistryLookup:
        rec = _SANDBOX_RECORDS.get(bi_number)
        return RegistryLookup(found=rec is not None, record=dict(rec) if rec else None,
                              official=False, source="SANDBOX_FICTICIO")


class OfficialRegistry:
    """Adaptador da fonte oficial (Servico de Identificacao / registo civil).

    Por implementar: so apos parceria institucional aprovada, com credenciais, documentacao e
    endpoints oficiais. Nao ha scraping nem acesso nao autorizado. Ate la, indisponivel,
    o que leva sempre a REVIEW_REQUIRED (nunca a rejeicao automatica)."""
    def lookup(self, bi_number: str) -> RegistryLookup:
        raise ProviderUnavailable("Integração oficial ainda não configurada")
