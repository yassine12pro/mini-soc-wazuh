# Déploiement Wazuh via Docker (Windows)

git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.0
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator

# Copier depuis ce dossier configs/docker/ :
# - docker-compose.yml (remplace celui du clone, mots de passe à adapter)
# - Dockerfile.victim
# - start.sh

docker compose up -d --build

# Dashboard : https://localhost (admin / mot de passe défini dans docker-compose.yml)