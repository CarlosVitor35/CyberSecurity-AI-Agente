# CyberSecurity IA — Agente Personalizado para Análise de Vulnerabilidades

## Visão geral

Este projeto apresenta a personalização de um agente de inteligência artificial com foco em **segurança da informação** e **análise de vulnerabilidades em código**. A proposta é orientar o agente para compreender o contexto apresentado, identificar possíveis falhas, avaliar seus riscos e recomendar medidas de correção com explicações claras.

O trabalho utiliza o **Hermes Agent** integrado ao **Visual Studio Code (VS Code)** e acrescenta instruções, uma skill especializada e uma base de conhecimento com fundamentos e boas práticas de segurança.

## Objetivos

- Especializar um agente de IA em análise de vulnerabilidades.
- Incentivar respostas contextualizadas, em vez de recomendações genéricas.
- Identificar falhas de segurança e explicar seus possíveis impactos.
- Orientar correções e práticas de desenvolvimento seguro.
- Padronizar as respostas em português brasileiro.
- Reforçar princípios fundamentais de segurança da informação.

## Escopo demonstrado

O material documenta as seguintes etapas:

1. Instalação e integração do Hermes Agent ao VS Code.
2. Preparação de um exemplo em Python contendo uma consulta SQL vulnerável.
3. Solicitação de análise de segurança ao agente.
4. Identificação de **SQL Injection** no processo de autenticação.
5. Explicação do impacto potencial da falha e apresentação de recomendações.
6. Demonstração de uma abordagem de correção com consulta parametrizada e armazenamento de senha por hash.
7. Criação de uma skill personalizada para análise de vulnerabilidades.
8. Elaboração de documentação e de uma base de conhecimento sobre segurança.
9. Ajuste das instruções que orientam o comportamento do agente.
10. Integração e teste do agente personalizado.

## Estrutura do material

As evidências visuais estão organizadas na pasta `screenshots/` (neste repositório, os arquivos PNG ficam na raiz para facilitar a visualização).

| Arquivos | Conteúdo |
|---|---|
| `01`–`03` | Instalação e integração do Hermes Agent |
| `04`–`10` | Análise da vulnerabilidade, recomendações e exemplo de correção |
| `11`–`14` | Criação e documentação da skill de segurança |
| `15`–`20` | Base de conhecimento e configuração do comportamento do agente |
| `21`–`22` | Teste e resposta do agente personalizado |

## Fundamentos de segurança considerados

A personalização é orientada por princípios e práticas como:

- **Confidencialidade:** limitar o acesso à informação a pessoas e processos autorizados.
- **Integridade:** preservar a exatidão e a confiabilidade dos dados.
- **Disponibilidade:** manter sistemas e informações acessíveis quando necessário.
- **Controle de acesso:** aplicar autenticação, autorização e privilégio mínimo.
- **Desenvolvimento seguro:** reduzir a introdução de vulnerabilidades durante a implementação.
- **Análise de riscos:** considerar contexto, probabilidade, impacto e severidade antes de recomendar ações.

## Exemplo prático: SQL Injection

O cenário demonstrado contém uma consulta SQL construída por interpolação direta de dados recebidos do usuário. Esse padrão pode permitir que uma entrada maliciosa altere a estrutura da consulta.

Entre as medidas apresentadas na análise estão:

- Utilizar consultas parametrizadas.
- Não armazenar senhas em texto puro.
- Aplicar uma função apropriada de derivação de chave para senhas, com salt individual.
- Comparar verificadores de senha de forma segura.
- Evitar mensagens de autenticação que revelem desnecessariamente se uma conta existe.
- Validar os tipos e os limites das entradas.

> **Observação:** as capturas de tela documentam o processo e os exemplos apresentados. Elas não substituem uma auditoria independente, testes abrangentes ou uma revisão de segurança do sistema completo.

## Tecnologias e ferramentas

- Python
- SQLite
- Hermes Agent
- Visual Studio Code
- Markdown

## Como visualizar

1. Abra o repositório no GitHub.
2. Consulte este `README.md` para entender o objetivo e as etapas do projeto.
3. Abra as imagens PNG para acompanhar a instalação, a análise, a criação da skill e os testes demonstrados.

## Segurança e uso responsável

Este projeto tem finalidade educacional e defensiva. Os exemplos de vulnerabilidade devem ser utilizados apenas em código próprio, ambientes de laboratório ou sistemas para os quais exista autorização explícita. As recomendações devem ser avaliadas e testadas antes de serem aplicadas em ambientes reais.

## Autor

Projeto desenvolvido como estudo prático de **Inteligência Artificial aplicada à Segurança da Informação**, com foco em análise de vulnerabilidades e orientação para desenvolvimento seguro.
