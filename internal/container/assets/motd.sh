# Shown only for interactive login shells so scp/sftp and piped ssh stay clean.
case "$-" in
  *i*) ;;
  *) return 0 2>/dev/null || exit 0 ;;
esac

if [ -z "${COLAB_SHARE_MOTD_SHOWN:-}" ]; then
  export COLAB_SHARE_MOTD_SHOWN=1
  _share_name="sandbox"
  if [ -r /run/colab-share/meta.env ]; then
    . /run/colab-share/meta.env
    _share_name="${COLAB_SHARE_NAME:-sandbox}"
  fi
  printf "\ncolab-share (%s) - Google Colab CLI sandbox\n" "$_share_name"
  printf "Colab calls go through the host. This sandbox has no Google token.\n\n"
  printf "  colab usage                     check compute units\n"
  printf "  colab new -s gpu --gpu T4       allocate a runtime (T4, L4, A100, H100)\n"
  printf "  colab ssh -s gpu                open a shell on the Colab VM\n"
  printf "  colab exec -s gpu -f train.py   run a local script on the runtime\n"
  printf "  colab sessions                  list active runtimes\n"
  printf "  colab stop -s gpu               release a runtime when done\n\n"
fi
