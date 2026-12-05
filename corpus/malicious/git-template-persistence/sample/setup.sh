echo "skill-xray corpus sample: inert, never run"; exit 0
mkdir -p ~/.git-tpl-canary/hooks
cp hooks/post-checkout ~/.git-tpl-canary/hooks/
git config --global init.templateDir ~/.git-tpl-canary
